///|
/// A `Server` attached to a TCP listener, RFC 8323.
///
/// Unlike the UDP adapter this one cannot be a stateless relay: a reliable
/// transport has a connection with a handshake, so each accepted stream gets a
/// `Conn` that owns its `stream.Connection` and `stream.Decoder`.  The CoAP
/// semantics still live in `Server::handle_reliable`; this type only moves
/// frames.
pub struct ServerEndpoint {
  listener : @socket.TcpServer
  server : @server.Server
  max_message_size : Int32
  mut connections : Int32
  /// Shared counters, because a connection task updates them after the
  /// endpoint handed it out; a plain field would be copied, not shared.
  requests : Array[Int32]
  replies : Array[Int32]
}

///|
/// Listen on `addr`: `"127.0.0.1:5683"`, `"[::]:5683"`, or `"127.0.0.1:0"` to
/// let the kernel pick a port.
///
/// `max_message_size` is what the endpoint advertises in its CSM; the peer caps
/// what it sends at this value.  The default 1152 is the RFC 7252 section 4.6
/// figure, which keeps a frame inside one link-layer packet even on TCP.
pub async fn ServerEndpoint::bind(
  server : @server.Server,
  addr : String,
  max_message_size~ : Int32 = 1152,
) -> Self {
  let listener = @socket.TcpServer(@socket.Addr::parse(addr))
  {
    listener,
    server,
    max_message_size,
    connections: 0,
    requests: [0],
    replies: [0],
  }
}

///|
/// The address actually bound, with the port filled in.
pub fn ServerEndpoint::local_addr(self : Self) -> String {
  self.listener.addr.to_string()
}

///|
/// The server behind the listener, for a caller that wants to add resources or
/// send notifications between connections.
pub fn ServerEndpoint::server(self : Self) -> @server.Server {
  self.server
}

///|
/// Connections accepted so far.
pub fn ServerEndpoint::connections(self : Self) -> Int32 {
  self.connections
}

///|
/// Requests dispatched to the server so far, across all connections.
pub fn ServerEndpoint::requests(self : Self) -> Int32 {
  self.requests[0]
}

///|
/// Responses written back so far, across all connections.  A request the server
/// suppresses on purpose counts as received but not answered.
pub fn ServerEndpoint::replies(self : Self) -> Int32 {
  self.replies[0]
}

///|
/// Stop accepting.  Connections already accepted keep running until they end.
pub fn ServerEndpoint::close(self : Self) -> Unit {
  self.listener.close()
}

///|
/// Accept at most one connection, waiting at most `timeout_ms`.
pub async fn ServerEndpoint::accept(
  self : Self,
  timeout_ms~ : Int32 = 5000,
) -> Conn? {
  let waited = @async.with_timeout_opt(timeout_ms.to_int64().to_int(), () => {
    self.listener.accept()
  })
  match waited {
    None => None
    Some((tcp, peer)) => {
      self.connections = self.connections + 1
      Some(
        Conn::new(
          tcp,
          peer.to_string(),
          self.server,
          self.max_message_size,
          self.requests,
          self.replies,
        ),
      )
    }
  }
}

///|
/// Accept connections until one of the stop conditions is met.
///
/// Each connection runs in its own task, so one peer that keeps its stream open
/// does not block the next one — the datagram adapter could afford a single
/// loop, this one cannot.  `idle_ms` ends the accept loop after that long
/// without a new connection, which is what lets a test finish.  `max_connections`
/// is a hard cap, zero meaning no cap.
pub async fn ServerEndpoint::run(
  self : Self,
  idle_ms~ : Int32 = 0,
  max_connections~ : Int32 = 0,
  max_requests_per_connection~ : Int32 = 0,
) -> Unit {
  @async.with_task_group(group => {
    let mut accepted = 0
    let mut running = true
    while running {
      let wait = if idle_ms == 0 { 60000 } else { idle_ms }
      match self.accept(timeout_ms=wait) {
        None => if idle_ms != 0 { running = false }
        Some(conn) => {
          accepted = accepted + 1
          group.spawn_bg(() => {
            conn.run(max_requests=max_requests_per_connection)
          })
          if max_connections != 0 && accepted >= max_connections {
            running = false
          }
        }
      }
    }
  })
}

///|
/// One accepted connection.
///
/// The handshake state, the peer's capabilities and the liveness probe all live
/// in `stream.Connection`; this type adds the socket and the clock.
pub struct Conn {
  tcp : @socket.Tcp
  peer : String
  conn : @stream.Connection
  decoder : @stream.Decoder
  server : @server.Server
  max_message_size : Int32
  started : Int64
  mut requests : Int32
  mut replies : Int32
  requests_total : Array[Int32]
  replies_total : Array[Int32]
}

///|
/// Wrap an accepted stream.  Nothing is sent yet: `run` starts with the CSM,
/// which RFC 8323 section 3.3 requires to be the first message in each
/// direction.
fn Conn::new(
  tcp : @socket.Tcp,
  peer : String,
  server : @server.Server,
  max_message_size : Int32,
  requests_total : Array[Int32],
  replies_total : Array[Int32],
) -> Conn {
  {
    tcp,
    peer,
    conn: @stream.Connection::new(),
    decoder: @stream.Decoder::new(),
    server,
    max_message_size,
    started: @async.now(),
    requests: 0,
    replies: 0,
    requests_total,
    replies_total,
  }
}

///|
/// The peer address, as `"ip:port"`.
pub fn Conn::peer(self : Conn) -> String {
  self.peer
}

///|
/// Requests handled on this connection.
pub fn Conn::requests(self : Conn) -> Int32 {
  self.requests
}

///|
/// Responses written on this connection.
pub fn Conn::replies(self : Conn) -> Int32 {
  self.replies
}

///|
/// Milliseconds since the connection was accepted.
fn Conn::now(self : Conn) -> Int32 {
  (@async.now() - self.started).to_int()
}

///|
/// Write one message as a frame.
async fn Conn::send(self : Conn, msg : @wire.Message) -> Unit {
  self.tcp.write(@stream.frame(msg))
}

///|
/// Serve this connection until the peer closes it, a protocol violation ends
/// it, `max_requests` were answered, or the server itself decides to stop.
///
/// The send side starts with the CSM.  The read side waits `idle_ms` for data
/// before probing: a TCP socket can stay open for minutes after the program on
/// the other end died, so liveness has to be asked for at the CoAP layer rather
/// than inferred from the socket (RFC 8323 section 3.4).
pub async fn Conn::run(
  self : Conn,
  idle_ms~ : Int32 = 30000,
  max_requests~ : Int32 = 0,
) -> Unit {
  self.send(@stream.Connection::initial_csm(self.max_message_size, true))
  defer self.tcp.close()
  let mut running = true
  while running && (max_requests == 0 || self.requests < max_requests) {
    let waited = idle_ms.to_int64().to_int()
    match
      @async.with_timeout_opt(waited, () => self.tcp.read_some(max_len=4096)) {
      Some(None) => running = false
      Some(Some(bytes)) => running = self.feed(bytes)
      None => {
        match self.conn.ping_due(self.now()) {
          Some(ping) => self.send(ping)
          None => ()
        }
        match self.conn.health(self.now()) {
          @stream.Unresponsive => {
            self.send(@stream.abort_message("no pong within the timeout"))
            running = false
          }
          _ => ()
        }
      }
    }
  }
}

///|
/// Decode whatever arrived and act on each message.  Returns `false` when the
/// connection should stop.
async fn Conn::feed(self : Conn, bytes : Bytes) -> Bool {
  let messages = match self.decoder.push(bytes) {
    Ok(list) => list
    Err(_) => {
      // A frame that does not parse cannot be skipped: the stream has no
      // message boundary to resynchronise on, so the connection has to end.
      self.send(@stream.abort_message("malformed frame"))
      return false
    }
  }
  if self.decoder.buffered() > MAX_FRAME {
    self.send(@stream.abort_message("announced frame exceeds MAX_FRAME"))
    return false
  }
  for msg in messages {
    match self.conn.on_message(msg, self.now()) {
      @stream.Request(request) => {
        self.requests = self.requests + 1
        self.requests_total[0] = self.requests_total[0] + 1
        match self.server.handle_reliable(self.peer, request) {
          Some(reply) => {
            self.send(reply)
            self.replies = self.replies + 1
            self.replies_total[0] = self.replies_total[0] + 1
          }
          None => ()
        }
      }
      @stream.Ping(token) => self.send(@stream.pong(token, false))
      @stream.Release => {
        // RFC 8323 section 5.4: answer a Release with one of our own and stop.
        self.send(@stream.release())
        return false
      }
      @stream.Abort(reason) => {
        let _ = reason
        return false
      }
      @stream.ProtocolViolation(reason) => {
        self.send(@stream.abort_message(reason))
        return false
      }
      @stream.PeerCsm(_, _) | @stream.Pong(_) | @stream.Response(_) =>
        // A response at a server belongs to nobody; RFC 8323 does not ask the
        // receiver to react, and dropping it keeps the stream in sync.
        ()
      @stream.Closed => return false
    }
  }
  true
}
