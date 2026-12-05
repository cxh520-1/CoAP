///|
/// A `Client` attached to a TCP connection, RFC 8323.
///
/// The exchange state machine from the datagram side does not apply here: there
/// is no retransmission timer, no NSTART slot and no message id to match on.
/// What remains is a token, a frame, and a stream that delivers whole messages
/// in order.  This type supplies the socket, the clock and the handshake.
pub struct ClientEndpoint {
  tcp : @socket.Tcp
  conn : @stream.Connection
  decoder : @stream.Decoder
  remote : String
  started : Int64
  max_message_size : Int32
  mut token_counter : Int32
}

///|
/// Connect to `remote` and complete the CSM exchange.
///
/// The CSM is sent immediately after the socket is up and the peer's CSM is
/// awaited before this returns: RFC 8323 section 3.3 makes both mandatory, and
/// a request sent before the peer's CSM arrives would be answered with an
/// Abort.  Failing the handshake closes the socket rather than leaking it.
pub async fn ClientEndpoint::connect(
  remote : String,
  max_message_size~ : Int32 = 1152,
  timeout_ms~ : Int32 = 5000,
) -> Result[Self, TcpError] {
  let tcp = @socket.Tcp::connect(@socket.Addr::parse(remote))
  let endpoint = {
    tcp,
    conn: @stream.Connection::new(),
    decoder: @stream.Decoder::new(),
    remote,
    started: @async.now(),
    max_message_size,
    token_counter: 0,
  }
  endpoint.send(@stream.Connection::initial_csm(max_message_size, true))
  match endpoint.handshake(timeout_ms~) {
    None => Ok(endpoint)
    Some(err) => {
      endpoint.close()
      Err(err)
    }
  }
}

///|
/// The address this endpoint connected to.
pub fn ClientEndpoint::remote(self : Self) -> String {
  self.remote
}

///|
/// The connection state, including the peer's advertised capabilities.
pub fn ClientEndpoint::connection(self : Self) -> @stream.Connection {
  self.conn
}

///|
/// Milliseconds since this endpoint was created.
pub fn ClientEndpoint::clock(self : Self) -> Int32 {
  (@async.now() - self.started).to_int()
}

///|
/// Close the stream.
pub fn ClientEndpoint::close(self : Self) -> Unit {
  self.tcp.close()
}

///|
/// Wait for the peer's CSM.  Returns `Protocol` when the peer sent an
/// application message first, which the connection layer already treats as a
/// violation and answers with an Abort.
/// Returns `None` on success and the reason on failure; an `Option` of the
/// error reads better here than a `Result` whose success value is `Unit`.
async fn ClientEndpoint::handshake(
  self : Self,
  timeout_ms~ : Int32 = 5000,
) -> TcpError? {
  let deadline = self.clock() + timeout_ms
  let mut outcome : TcpError? = Some(Timeout)
  let mut waiting = true
  while waiting {
    let remaining = deadline - self.clock()
    if remaining <= 0 {
      outcome = Some(Timeout)
      waiting = false
      continue
    }
    match
      @async.with_timeout_opt(remaining.to_int64().to_int(), () => {
        self.tcp.read_some(max_len=4096)
      }) {
      None => {
        outcome = Some(Timeout)
        waiting = false
      }
      Some(None) => {
        outcome = Some(Closed)
        waiting = false
      }
      Some(Some(bytes)) =>
        match self.decoder.push(bytes) {
          Err(_) => {
            outcome = Some(Protocol("malformed frame"))
            waiting = false
          }
          Ok(messages) =>
            for msg in messages {
              match self.conn.on_message(msg, self.clock()) {
                @stream.PeerCsm(_, _) => {
                  outcome = None
                  waiting = false
                }
                @stream.ProtocolViolation(reason) => {
                  outcome = Some(Protocol(reason))
                  waiting = false
                }
                @stream.Abort(reason) => {
                  outcome = Some(PeerAbort(reason))
                  waiting = false
                }
                @stream.Release => {
                  outcome = Some(Closed)
                  waiting = false
                }
                @stream.Ping(token) => self.send(@stream.pong(token, false))
                @stream.Response(_) | @stream.Pong(_) | @stream.Request(_) => ()
                @stream.Closed => {
                  outcome = Some(Closed)
                  waiting = false
                }
              }
            }
        }
    }
  }
  outcome
}

///|
/// Send one frame.
async fn ClientEndpoint::send(self : Self, msg : @wire.Message) -> Unit {
  self.tcp.write(@stream.frame(msg))
}

///|
/// A fresh two-byte token.  Tokens only have to differ between exchanges that
/// are outstanding at the same time, and two bytes is what the demos use; a
/// caller that runs thousands of concurrent exchanges per connection should
/// drive `stream` itself and pick wider tokens.
fn ClientEndpoint::next_token(self : Self) -> Bytes {
  self.token_counter = (self.token_counter + 1) % 0x10000
  Bytes::from_array([
    @wire.int_byte(self.token_counter >> 8),
    @wire.int_byte(self.token_counter),
  ])
}

///|
/// Build a GET for `path` and wait for its response.
pub async fn ClientEndpoint::get(
  self : Self,
  path : String,
  timeout_ms~ : Int32 = 5000,
) -> Result[@wire.Message, TcpError] {
  let token = self.next_token()
  let request = @wire.Message::new(@wire.Non, @wire.Code::get(), 0, token).set_uri_path(
    path,
  )
  self.request(request, token, timeout_ms~)
}

///|
/// Build a POST carrying `payload` for `path` and wait for its response.
pub async fn ClientEndpoint::post(
  self : Self,
  path : String,
  payload : Bytes,
  timeout_ms~ : Int32 = 5000,
) -> Result[@wire.Message, TcpError] {
  let token = self.next_token()
  let request = @wire.Message::new(@wire.Non, @wire.Code::post(), 0, token)
    .set_uri_path(path)
    .with_payload(payload)
  self.request(request, token, timeout_ms~)
}

///|
/// Fetch a whole representation, following `Block2` until the last block
/// arrives.
///
/// Block-wise transfer survives on a reliable transport (RFC 8323 section 5.5),
/// so the same follow-up rule applies: each block is a fresh request with a
/// fresh token, carrying the next `Block2` number the collector expects.
pub async fn ClientEndpoint::get_whole(
  self : Self,
  path : String,
  timeout_ms~ : Int32 = 5000,
) -> Result[Bytes, TcpError] {
  let collector = @blockwise.Block2Collector::new()
  let mut reply = match self.get(path, timeout_ms~) {
    Ok(reply) => reply
    Err(err) => return Err(err)
  }
  let mut whole : Result[Bytes, TcpError] = Err(Timeout)
  let mut more = true
  while more {
    match collector.push(reply) {
      Ok(Complete(body)) => {
        whole = Ok(body)
        more = false
      }
      Ok(AwaitingMore) => {
        let token = self.next_token()
        let next = @wire.Message::new(@wire.Non, @wire.Code::get(), 0, token)
          .set_uri_path(path)
          .add_option(
            @blockwise.Block::new(
              collector.expected_num(),
              false,
              collector.szx(),
            ).to_option(@wire.OPT_BLOCK2),
          )
        match self.request(next, token, timeout_ms~) {
          Ok(block) => reply = block
          Err(err) => {
            whole = Err(err)
            more = false
          }
        }
      }
      Err(err) => {
        whole = Err(Blockwise(err))
        more = false
      }
    }
  }
  whole
}

///|
/// Send `request` and wait for the response that carries `token`.
///
/// Reads are bounded by the remaining time to the deadline, so a peer that
/// answers slowly does not hang the call.  A read that times out is retried
/// rather than treated as fatal, which is why the loop recomputes `remaining`
/// from the clock instead of trusting one timeout.
async fn ClientEndpoint::request(
  self : Self,
  request : @wire.Message,
  token : Bytes,
  timeout_ms~ : Int32 = 5000,
) -> Result[@wire.Message, TcpError] {
  self.send(request)
  let deadline = self.clock() + timeout_ms
  let mut outcome : Result[@wire.Message, TcpError] = Err(Timeout)
  let mut waiting = true
  while waiting {
    let remaining = deadline - self.clock()
    if remaining <= 0 {
      outcome = Err(Timeout)
      waiting = false
      continue
    }
    match
      @async.with_timeout_opt(remaining.to_int64().to_int(), () => {
        self.tcp.read_some(max_len=4096)
      }) {
      None => {
        outcome = Err(Timeout)
        waiting = false
      }
      Some(None) => {
        outcome = Err(Closed)
        waiting = false
      }
      Some(Some(bytes)) =>
        match self.decoder.push(bytes) {
          Err(_) => {
            outcome = Err(Protocol("malformed frame"))
            waiting = false
          }
          Ok(messages) =>
            for msg in messages {
              match self.conn.on_message(msg, self.clock()) {
                @stream.Response(reply) =>
                  if reply.token() == token {
                    outcome = Ok(reply)
                    waiting = false
                  }
                @stream.Ping(ping_token) =>
                  self.send(@stream.pong(ping_token, false))
                @stream.Release => {
                  outcome = Err(Closed)
                  waiting = false
                }
                @stream.Abort(reason) => {
                  outcome = Err(PeerAbort(reason))
                  waiting = false
                }
                @stream.ProtocolViolation(reason) => {
                  outcome = Err(Protocol(reason))
                  waiting = false
                }
                @stream.PeerCsm(_, _) | @stream.Pong(_) | @stream.Request(_) =>
                  ()
                @stream.Closed => {
                  outcome = Err(Closed)
                  waiting = false
                }
              }
            }
        }
    }
  }
  outcome
}
