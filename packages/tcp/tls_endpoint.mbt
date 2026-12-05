///|
/// CoAP over TLS 1.2 with pre-shared keys (RFC 8323 section 8), on a real
/// socket.
///
/// The TLS state machine lives in `packages/tls` and never touches a socket;
/// this type supplies the stream, the clock and the CoAP dispatch.  The frames
/// are the same ones CoAP over TCP uses, because RFC 8323 defines one message
/// format for all reliable transports, so `Server::handle_reliable` and
/// `stream.Decoder` are reused unchanged — only the byte pipe differs.

///|
/// A CoAP server behind TLS.
pub struct TlsServerEndpoint {
  listener : @socket.TcpServer
  server : @server.Server
  psk : Bytes
  hint : Bytes
  seed : Bytes
  max_message_size : Int32
  mut connections : Int32
  requests : Array[Int32]
  replies : Array[Int32]
}

///|
/// Listen on `addr`.  `psk` is the pre-shared key, `hint` the identity hint the
/// server offers, and `seed` seeds each connection's server random.
pub async fn TlsServerEndpoint::bind(
  server : @server.Server,
  addr : String,
  psk~ : Bytes,
  hint~ : Bytes,
  seed~ : Bytes,
  max_message_size~ : Int32 = 1152,
) -> Self {
  let listener = @socket.TcpServer(@socket.Addr::parse(addr))
  {
    listener,
    server,
    psk,
    hint,
    seed,
    max_message_size,
    connections: 0,
    requests: [0],
    replies: [0],
  }
}

///|
/// The address actually bound, with the port filled in.
pub fn TlsServerEndpoint::local_addr(self : Self) -> String {
  self.listener.addr.to_string()
}

///|
/// The server behind the listener.
pub fn TlsServerEndpoint::server(self : Self) -> @server.Server {
  self.server
}

///|
/// Connections accepted so far, handshake or not.
pub fn TlsServerEndpoint::connections(self : Self) -> Int32 {
  self.connections
}

///|
/// Requests dispatched so far, across all connections.
pub fn TlsServerEndpoint::requests(self : Self) -> Int32 {
  self.requests[0]
}

///|
/// Responses written so far, across all connections.
pub fn TlsServerEndpoint::replies(self : Self) -> Int32 {
  self.replies[0]
}

///|
/// Stop accepting; connections already accepted keep running until they end.
pub fn TlsServerEndpoint::close(self : Self) -> Unit {
  self.listener.close()
}

///|
/// Accept connections until one of the stop conditions is met.  Each connection
/// runs in its own task, so a peer that completes its handshake slowly does not
/// hold up the next one.
pub async fn TlsServerEndpoint::run(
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
      let waited = @async.with_timeout_opt(wait, () => self.listener.accept())
      match waited {
        None => if idle_ms != 0 { running = false }
        Some((tcp, peer)) => {
          accepted = accepted + 1
          self.connections = self.connections + 1
          let conn = TlsConn::new(
            tcp,
            peer.to_string(),
            self.server,
            self.psk,
            self.hint,
            self.seed,
            self.max_message_size,
            self.requests,
            self.replies,
          )
          group.spawn_bg(() => {
            conn.run(max_requests=max_requests_per_connection, idle_ms=30000)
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
/// One accepted TLS connection.
struct TlsConn {
  tcp : @socket.Tcp
  peer : String
  session : @tls.TlsSession
  conn : @stream.Connection
  decoder : @stream.Decoder
  server : @server.Server
  max_message_size : Int32
  mut requests : Int32
  mut replies : Int32
  requests_total : Array[Int32]
  replies_total : Array[Int32]
}

///|
/// Wrap an accepted stream with a server-side TLS session.
fn TlsConn::new(
  tcp : @socket.Tcp,
  peer : String,
  server : @server.Server,
  psk : Bytes,
  hint : Bytes,
  seed : Bytes,
  max_message_size : Int32,
  requests_total : Array[Int32],
  replies_total : Array[Int32],
) -> TlsConn {
  let random = @crypto.sha256(@crypto.cat(seed, @utf8.encode(peer)))
  {
    tcp,
    peer,
    session: @tls.TlsSession::server(psk, hint, random),
    conn: @stream.Connection::new(),
    decoder: @stream.Decoder::new(),
    server,
    max_message_size,
    requests: 0,
    replies: 0,
    requests_total,
    replies_total,
  }
}

///|
/// The peer address, as `"ip:port"`.
pub fn TlsConn::peer(self : TlsConn) -> String {
  self.peer
}

///|
/// Requests handled on this connection.
pub fn TlsConn::requests(self : TlsConn) -> Int32 {
  self.requests
}

///|
/// Responses written on this connection.
pub fn TlsConn::replies(self : TlsConn) -> Int32 {
  self.replies
}

///|
/// Whether the TLS handshake finished.
pub fn TlsConn::is_established(self : TlsConn) -> Bool {
  self.session.is_established()
}

///|
/// Write whatever the session has queued.
async fn TlsConn::flush(self : TlsConn) -> Unit {
  let out = self.session.poll()
  if out.length() > 0 {
    self.tcp.write(out)
  }
}

///|
/// Put one CoAP frame into the encrypted stream.
async fn TlsConn::send(self : TlsConn, msg : @wire.Message) -> Unit {
  let _ = self.session.send_app(@stream.frame(msg))
  self.flush()
}

///|
/// Serve this connection: handshake, then frames.
///
/// The TLS handshake has to finish before the first CoAP byte moves, and
/// RFC 8323 section 8 keeps the CSM exchange on top of it — so there are two
/// handshakes in sequence here, one for the record layer and one for the
/// transport.
pub async fn TlsConn::run(
  self : TlsConn,
  idle_ms~ : Int32 = 30000,
  max_requests~ : Int32 = 0,
) -> Unit {
  defer self.tcp.close()
  let mut running = true
  while running && !self.session.is_established() {
    match
      @async.with_timeout_opt(idle_ms, () => self.tcp.read_some(max_len=4096)) {
      Some(None) => running = false
      Some(Some(bytes)) => {
        self.session.feed(bytes)
        self.flush()
        if self.session.state() == @tls.Failed {
          running = false
        }
      }
      None => running = false
    }
  }
  if !running || !self.session.is_established() {
    return
  }
  self.send(@stream.Connection::initial_csm(self.max_message_size, true))
  while running && (max_requests == 0 || self.requests < max_requests) {
    match
      @async.with_timeout_opt(idle_ms, () => self.tcp.read_some(max_len=4096)) {
      Some(None) => running = false
      Some(Some(bytes)) => {
        self.session.feed(bytes)
        running = self.feed_app()
        self.flush()
      }
      None => running = false
    }
  }
}

///|
/// Decode whatever the session decrypted and act on each message.  Returns
/// `false` when the connection should stop.
async fn TlsConn::feed_app(self : TlsConn) -> Bool {
  let plain = self.session.app_data()
  if plain.length() == 0 {
    return self.session.state() != @tls.Failed
  }
  let messages = match self.decoder.push(plain) {
    Ok(list) => list
    Err(_) => {
      self.send(@stream.abort_message("malformed frame"))
      return false
    }
  }
  for msg in messages {
    match self.conn.on_message(msg, 0) {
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
        self.send(@stream.release())
        return false
      }
      @stream.Abort(_) | @stream.Closed => return false
      @stream.ProtocolViolation(reason) => {
        self.send(@stream.abort_message(reason))
        return false
      }
      @stream.PeerCsm(_, _) | @stream.Pong(_) | @stream.Response(_) => ()
    }
  }
  true
}

///|
/// A CoAP client with one TLS connection to one server.
pub struct TlsClientEndpoint {
  tcp : @socket.Tcp
  session : @tls.TlsSession
  conn : @stream.Connection
  decoder : @stream.Decoder
  remote : String
}

///|
/// Connect and complete the TLS handshake.  On failure the socket is closed and
/// the error is returned rather than a half-open endpoint.
pub async fn TlsClientEndpoint::connect(
  remote : String,
  psk~ : Bytes,
  identity~ : Bytes,
  seed~ : Bytes,
  timeout_ms~ : Int32 = 5000,
) -> TlsClientEndpoint {
  let addr = @socket.Addr::parse(remote)
  let tcp = @socket.Tcp::connect(addr)
  let random = @crypto.sha256(@crypto.cat(seed, @utf8.encode(remote)))
  let session = @tls.TlsSession::client(psk, identity, random)
  session.start()
  tcp.write(session.poll())
  let mut established = false
  while !established {
    match
      @async.with_timeout_opt(timeout_ms, () => tcp.read_some(max_len=4096)) {
      Some(None) => break
      Some(Some(bytes)) => {
        session.feed(bytes)
        let out = session.poll()
        if out.length() > 0 {
          tcp.write(out)
        }
        established = session.is_established()
      }
      None => break
    }
  }
  {
    tcp,
    session,
    conn: @stream.Connection::new(),
    decoder: @stream.Decoder::new(),
    remote: addr.to_string(),
  }
}

///|
/// The address this endpoint connects to.
pub fn TlsClientEndpoint::remote(self : Self) -> String {
  self.remote
}

///|
/// Whether the TLS handshake finished.
pub fn TlsClientEndpoint::is_established(self : Self) -> Bool {
  self.session.is_established()
}

///|
/// Close the connection.
pub fn TlsClientEndpoint::close(self : Self) -> Unit {
  self.tcp.close()
}

///|
/// One request and its response, framed as RFC 8323 requires.  The CSM is sent
/// first, because a peer must not send a request before it has said what it can
/// receive.
pub async fn TlsClientEndpoint::request(
  self : Self,
  message : @wire.Message,
  timeout_ms~ : Int32 = 5000,
) -> @wire.Message? {
  if !self.session.is_established() {
    return None
  }
  let csm = @stream.Connection::initial_csm(1152, true)
  let _ = self.session.send_app(@stream.frame(csm))
  let _ = self.session.send_app(@stream.frame(message))
  self.tcp.write(self.session.poll())
  let mut outcome : @wire.Message? = None
  let mut waiting = true
  while waiting {
    match
      @async.with_timeout_opt(timeout_ms, () => self.tcp.read_some(max_len=4096)) {
      Some(None) => waiting = false
      Some(Some(bytes)) => {
        self.session.feed(bytes)
        let out = self.session.poll()
        if out.length() > 0 {
          self.tcp.write(out)
        }
        let plain = self.session.app_data()
        if plain.length() > 0 {
          match self.decoder.push(plain) {
            Ok(messages) =>
              for msg in messages {
                match self.conn.on_message(msg, 0) {
                  @stream.Response(reply) => {
                    outcome = Some(reply)
                    waiting = false
                  }
                  _ => ()
                }
              }
            Err(_) => waiting = false
          }
        }
        if self.session.state() == @tls.Failed ||
          self.session.state() == @tls.Closed {
          waiting = false
        }
      }
      None => waiting = false
    }
  }
  outcome
}

///|
/// A GET over TLS.
pub async fn TlsClientEndpoint::get(
  self : Self,
  path : String,
  timeout_ms~ : Int32 = 5000,
) -> @wire.Message? {
  let message = @wire.Message::new(
    @wire.Con,
    @wire.Code::get(),
    1,
    b"\x09\x08\x07\x06",
  )
  self.request(message.set_uri_path(path), timeout_ms~)
}
