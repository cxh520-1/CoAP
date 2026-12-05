///|
/// A `Client` attached to a UDP socket.
///
/// The exchange state machine — tokens, retransmission back-off, NSTART, the
/// 247 second ceiling after an empty ACK — stays in the core where it is
/// tested without a network.  This type supplies the two things the core
/// deliberately refuses to own: a socket and a clock.  It drives one exchange
/// at a time, which is what a request/response call site wants; a caller that
/// needs concurrent observations should drive `Client` itself and use the
/// socket directly.
pub struct ClientEndpoint {
  socket : @socket.UdpClient
  client : @client.Client
  remote : String
  started : Int64
}

///|
/// Connect to `remote`, for example `"127.0.0.1:5683"`.
///
/// The socket is connected, so the kernel drops datagrams from any other
/// address: a stray packet cannot be mistaken for the answer to the request in
/// flight, and a spoofed source has to survive the connect check first.
pub async fn ClientEndpoint::connect(remote : String) -> Self {
  let addr = @socket.Addr::parse(remote)
  {
    socket: @socket.UdpClient(addr),
    client: @client.Client::new(),
    remote: addr.to_string(),
    started: @async.now(),
  }
}

///|
/// The address this endpoint sends to.
pub fn ClientEndpoint::remote(self : Self) -> String {
  self.remote
}

///|
/// The exchange state machine, for a caller that wants to send notifications,
/// register observations or inspect `pending`.
pub fn ClientEndpoint::client(self : Self) -> @client.Client {
  self.client
}

///|
/// Close the socket.
pub fn ClientEndpoint::close(self : Self) -> Unit {
  self.socket.close()
}

///|
/// Milliseconds since this endpoint was created — the clock this endpoint hands
/// to the state machine.
///
/// CoAP timers only ever compare differences, so a relative clock is enough,
/// and starting at zero avoids handing a 48 bit millisecond count to the 32 bit
/// fields of the exchange state machine.  Relative to process start the clock
/// cannot jump backwards when the system time is corrected, which a raw
/// `now()` would not guarantee.
///
/// A caller that builds its own request and passes it to `drive` should stamp
/// it with this value, not with `0`: the deadline of a fresh exchange is
/// derived from the time it was registered.
pub fn ClientEndpoint::clock(self : Self) -> Int32 {
  (@async.now() - self.started).to_int()
}

///|
/// Build a confirmable GET for `path`.
pub async fn ClientEndpoint::get(
  self : Self,
  path : String,
  timeout_ms~ : Int32 = 5000,
) -> Result[@wire.Message, EndpointError] {
  let request = self.client.request(
    @wire.Con,
    @wire.Code::get(),
    path,
    self.clock(),
  )
  self.drive(request, timeout_ms~)
}

///|
/// Build a confirmable POST carrying `payload` for `path`.
pub async fn ClientEndpoint::post(
  self : Self,
  path : String,
  payload : Bytes,
  timeout_ms~ : Int32 = 5000,
) -> Result[@wire.Message, EndpointError] {
  let request = self.client
    .request(@wire.Con, @wire.Code::post(), path, self.clock())
    .with_payload(payload)
  self.drive(request, timeout_ms~)
}

///|
/// Fetch a whole representation, following `Block2` until the last block
/// arrives.
///
/// The first request carries no block option, so a resource that fits one
/// datagram costs exactly one round trip and only a server that answers with
/// `Block2` pays for the rest.  Every follow-up is a fresh request with a fresh
/// token, which RFC 7959 section 2.6 requires: blocks of one representation are
/// separate exchanges, and reusing the token would let a server match a block
/// request against the wrong observation or the wrong retransmission.
pub async fn ClientEndpoint::get_whole(
  self : Self,
  path : String,
  timeout_ms~ : Int32 = 5000,
) -> Result[Bytes, EndpointError] {
  let collector = @blockwise.Block2Collector::new()
  let first = match self.get(path, timeout_ms~) {
    Ok(reply) => reply
    Err(err) => return Err(err)
  }
  let mut reply = first
  let mut whole : Result[Bytes, EndpointError] = Err(Timeout)
  let mut more = true
  while more {
    match collector.push(reply) {
      Ok(Complete(body)) => {
        whole = Ok(body)
        more = false
      }
      Ok(AwaitingMore) => {
        let next = self.client.block_request(
          path,
          collector.expected_num(),
          collector.szx(),
          self.clock(),
        )
        match self.drive(next, timeout_ms~) {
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
/// Send `request` and wait for the response that matches its token.
///
/// The wait is a real wait, not a poll: it sleeps until the next deadline the
/// state machine reports, so retransmissions leave at the time RFC 7252 section
/// 4.2 asks for rather than on a fixed tick.  A datagram that fails to decode,
/// or that belongs to an exchange this endpoint is not running, is ignored —
/// the state machine already returns `Unmatched` for it.
pub async fn ClientEndpoint::drive(
  self : Self,
  request : @wire.Message,
  timeout_ms~ : Int32 = 5000,
) -> Result[@wire.Message, EndpointError] {
  let datagram = match request.encode() {
    Ok(bytes) => bytes
    Err(err) => return Err(Encoding(err))
  }
  let token = request.token()
  let buffer = FixedArray::make(MAX_DATAGRAM, b'\x00')
  let deadline = self.clock() + timeout_ms.to_int64().to_int()
  self.socket.send(datagram)
  let mut outcome : Result[@wire.Message, EndpointError] = Err(Timeout)
  let mut waiting = true
  while waiting {
    let now = self.clock()
    if now >= deadline {
      break
    }
    let wake = match self.client.next_deadline() {
      None => deadline
      Some(next) => if next < deadline { next } else { deadline }
    }
    let sleep_ms = if wake - now < 1 { 1 } else { wake - now }
    match @async.with_timeout_opt(sleep_ms, () => self.socket.recv(buffer)) {
      None => ()
      Some(length) => {
        let datagram = datagram_of(buffer, length)
        match decode_datagram(datagram) {
          None => ()
          Some(incoming) =>
            match self.client.on_message(incoming, self.clock()) {
              @client.Reply(reply) => {
                // A separate response is confirmable in its own right; leaving
                // it unacknowledged makes the server retransmit it for the
                // whole exchange lifetime.
                match @client.Client::acknowledge(reply) {
                  Some(ack) =>
                    match ack.encode() {
                      Ok(bytes) => self.socket.send(bytes)
                      Err(_) => ()
                    }
                  None => ()
                }
                if reply.token() == token {
                  outcome = Ok(reply)
                  waiting = false
                }
              }
              _ => ()
            }
        }
      }
    }
    if waiting {
      for action in self.client.tick(self.clock()) {
        match action {
          @client.Send(message) | @client.Retransmit(message) =>
            match message.encode() {
              Ok(bytes) => self.socket.send(bytes)
              Err(_) => ()
            }
          @client.TimedOut(timed_out) =>
            if timed_out == token {
              outcome = Err(Timeout)
              waiting = false
            }
        }
      }
    }
  }
  outcome
}
