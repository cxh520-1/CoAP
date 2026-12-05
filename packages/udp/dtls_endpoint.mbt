///|
/// CoAP over DTLS 1.2 with pre-shared keys (RFC 7252 section 9.1), on a real
/// socket.
///
/// One DTLS association per peer address, exactly as RFC 7252 section 9.1.2
/// describes: the record layer is the security boundary, and everything above
/// it is the same CoAP that runs over plain UDP — so the decrypted payload is
/// handed to `Server::handle_wire`, unchanged, and the reply goes back through
/// the same association.
///
/// The DTLS state machine itself lives in `packages/tls` and never touches a
/// socket; this type supplies the datagrams and the clock.

///|
/// One peer's association, kept with the address it came from so a server can
/// send a retransmission without waiting for the peer to speak first.
pub struct SecurePeer {
  key : String
  addr : @socket.Addr
  session : @tls.DtlsAssociation
}

///|
/// A CoAP server behind DTLS.
pub struct SecureServerEndpoint {
  socket : @socket.UdpServer
  server : @server.Server
  psk : Bytes
  hint : Bytes
  seed : Bytes
  peers : Array[SecurePeer]
  started : Int64
  mut datagrams : Int32
  mut replies : Int32
  mut handshakes : Int32
}

///|
/// Bind to `addr`.  `psk` is the key shared with every client, `hint` is the
/// identity hint offered in the ServerKeyExchange (may be empty), and `seed`
/// seeds the server random and the cookie key — the caller supplies it because
/// this package, like the rest of the library, owns no entropy source.
pub async fn SecureServerEndpoint::bind(
  server : @server.Server,
  addr : String,
  psk~ : Bytes,
  hint~ : Bytes,
  seed~ : Bytes,
) -> Self {
  let socket = @socket.UdpServer(@socket.Addr::parse(addr))
  {
    socket,
    server,
    psk,
    hint,
    seed,
    peers: [],
    started: @async.now(),
    datagrams: 0,
    replies: 0,
    handshakes: 0,
  }
}

///|
/// The address actually bound, with the port filled in.
pub fn SecureServerEndpoint::local_addr(self : Self) -> String {
  self.socket.addr.to_string()
}

///|
/// The server behind the socket.
pub fn SecureServerEndpoint::server(self : Self) -> @server.Server {
  self.server
}

///|
/// Datagrams received, including the ones the record layer rejected.
pub fn SecureServerEndpoint::datagrams(self : Self) -> Int32 {
  self.datagrams
}

///|
/// Responses written back.
pub fn SecureServerEndpoint::replies(self : Self) -> Int32 {
  self.replies
}

///|
/// Handshakes that completed.  A peer that fails the handshake never counts.
pub fn SecureServerEndpoint::handshakes(self : Self) -> Int32 {
  self.handshakes
}

///|
/// Peers holding an association, established or not.
pub fn SecureServerEndpoint::peers(self : Self) -> Int32 {
  self.peers.length()
}

///|
/// Stop serving; a pending receive fails and the loop unwinds.
pub fn SecureServerEndpoint::close(self : Self) -> Unit {
  self.socket.close()
}

///|
/// Milliseconds since the endpoint was created, the base for every DTLS timer.
fn SecureServerEndpoint::clock(self : Self) -> Int32 {
  (@async.now() - self.started).to_int()
}

///|
/// The association for one peer, created on first contact.
///
/// The server random is derived from the endpoint seed and the peer address, so
/// two peers never share a random; the cookie key is the same for all of them,
/// because a cookie has to be verifiable before any per-peer state exists.
fn SecureServerEndpoint::association(
  self : Self,
  peer : @socket.Addr,
  key : String,
) -> @tls.DtlsAssociation {
  for entry in self.peers {
    if entry.key == key {
      return entry.session
    }
  }
  let random = @crypto.sha256(
    @crypto.cat(@crypto.cat(self.seed, @utf8.encode(key)), b"\x01"),
  )
  let secret = @crypto.sha256(@crypto.cat(self.seed, b"\x02"))
  let session = @tls.DtlsAssociation::server(
    self.psk,
    self.hint,
    random,
    key,
    secret,
  )
  self.peers.push({ key, addr: peer, session, })
  session
}

///|
/// Send whatever an association wants sent to its peer.
async fn SecureServerEndpoint::flush(
  self : Self,
  peer : @socket.Addr,
  session : @tls.DtlsAssociation,
) -> Unit {
  let out = session.poll()
  if out.length() > 0 {
    self.socket.sendto(out, peer)
  }
}

///|
/// Receive at most one datagram and process it.  Returns `false` when nothing
/// arrived within `timeout_ms`, so the caller can do other work in between.
pub async fn SecureServerEndpoint::serve_once(
  self : Self,
  timeout_ms~ : Int32 = 1000,
) -> Bool {
  let buffer = FixedArray::make(MAX_DATAGRAM, b'\x00')
  let received = @async.with_timeout_opt(timeout_ms, () => {
    self.socket.recvfrom(buffer)
  })
  match received {
    None => {
      self.advance_timers()
      false
    }
    Some((length, peer)) => {
      self.datagrams = self.datagrams + 1
      self.deliver(peer, datagram_of(buffer, length))
      true
    }
  }
}

///|
/// Hand one datagram to its association, answer whatever CoAP requests came
/// out of it, and send the association's own output.
async fn SecureServerEndpoint::deliver(
  self : Self,
  peer : @socket.Addr,
  datagram : Bytes,
) -> Unit {
  let key = peer.to_string()
  let session = self.association(peer, key)
  let was_established = session.is_established()
  session.feed(datagram, self.clock())
  if !was_established && session.is_established() {
    self.handshakes = self.handshakes + 1
  }
  if session.is_established() {
    for message in session.app_messages() {
      match self.server.handle_wire(key, message) {
        Ok(Some(reply)) =>
          if session.send_app(reply) {
            self.replies = self.replies + 1
          }
        Ok(None) | Err(_) => ()
      }
    }
  }
  self.flush(peer, session)
}

///|
/// Advance every association's retransmission timer, and send whatever that
/// produces.  Without this a flight that a peer never saw would never be
/// repeated, because a DTLS server has no request to answer.
async fn SecureServerEndpoint::advance_timers(self : Self) -> Unit {
  let now = self.clock()
  for entry in self.peers {
    entry.session.tick(now)
    self.flush(entry.addr, entry.session)
  }
}

///|
/// Serve until one of the stop conditions is met.  `max_datagrams` counts
/// datagrams consumed; `idle_ms` ends the loop after that long without traffic.
pub async fn SecureServerEndpoint::run(
  self : Self,
  max_datagrams~ : Int32 = 0,
  idle_ms~ : Int32 = 0,
) -> Unit {
  let mut served = 0
  while max_datagrams == 0 || served < max_datagrams {
    let waited = if idle_ms == 0 { 300 } else { idle_ms }
    if self.serve_once(timeout_ms=waited) {
      served = served + 1
    } else if idle_ms != 0 {
      break
    }
  }
}

///|
/// A CoAP client with one DTLS association to one server.
pub struct SecureClientEndpoint {
  socket : @socket.UdpClient
  remote : @socket.Addr
  session : @tls.DtlsAssociation
  started : Int64
}

///|
/// Open a socket towards `remote`.  No handshake happens yet: `handshake` or the
/// first `request` drives it.
pub async fn SecureClientEndpoint::connect(
  remote : String,
  psk~ : Bytes,
  identity~ : Bytes,
  seed~ : Bytes,
) -> Self {
  let addr = @socket.Addr::parse(remote)
  let socket = @socket.UdpClient(addr)
  let random = @crypto.sha256(@crypto.cat(seed, b"\x03"))
  {
    socket,
    remote: addr,
    session: @tls.DtlsAssociation::client(psk, identity, random, remote),
    started: @async.now(),
  }
}

///|
/// The address this endpoint sends to.
pub fn SecureClientEndpoint::remote(self : Self) -> String {
  self.remote.to_string()
}

///|
/// Milliseconds since the endpoint was created.
pub fn SecureClientEndpoint::clock(self : Self) -> Int32 {
  (@async.now() - self.started).to_int()
}

///|
/// Whether the association is usable.
pub fn SecureClientEndpoint::is_established(self : Self) -> Bool {
  self.session.is_established()
}

///|
/// The reason the association failed, or the empty string.
pub fn SecureClientEndpoint::error(self : Self) -> String {
  self.session.error()
}

///|
/// Close the socket.
pub fn SecureClientEndpoint::close(self : Self) -> Unit {
  self.socket.close()
}

///|
/// Send whatever the association has queued.
async fn SecureClientEndpoint::flush(self : Self) -> Unit {
  let out = self.session.poll()
  if out.length() > 0 {
    self.socket.send(out)
  }
}

///|
/// Wait for one datagram and feed it to the association.  Returns false on
/// timeout, which is the caller's signal to check its deadline.
async fn SecureClientEndpoint::pump(self : Self, timeout_ms : Int32) -> Bool {
  if timeout_ms <= 0 {
    return false
  }
  let buffer = FixedArray::make(MAX_DATAGRAM, b'\x00')
  match @async.with_timeout_opt(timeout_ms, () => self.socket.recv(buffer)) {
    None => false
    Some(length) => {
      let datagram = datagram_of(buffer, length)
      self.session.feed(datagram, self.clock())
      self.flush()
      true
    }
  }
}

///|
/// Drive the handshake to completion, or give up after `timeout_ms`.
///
/// The client speaks first, so this sends the opening flight and then pumps
/// until the association is established.  Retransmissions are driven by the
/// association's own timer, which is why the loop also calls `tick`.
pub async fn SecureClientEndpoint::handshake(
  self : Self,
  timeout_ms~ : Int32 = 5000,
) -> Bool {
  let deadline = self.clock() + timeout_ms
  self.session.start(self.clock())
  self.flush()
  while !self.session.is_established() {
    let left = deadline - self.clock()
    if left <= 0 {
      return false
    }
    if !self.pump(left) {
      return false
    }
    self.session.tick(self.clock())
    self.flush()
  }
  true
}

///|
/// One request, one response: the datagram equivalent of `ClientEndpoint::drive`.
pub async fn SecureClientEndpoint::request(
  self : Self,
  message : @wire.Message,
  timeout_ms~ : Int32 = 5000,
) -> @wire.Message? {
  if !self.handshake(timeout_ms~) {
    return None
  }
  let bytes = match @wire.Message::encode(message) {
    Ok(bytes) => bytes
    Err(_) => return None
  }
  if !self.session.send_app(bytes) {
    return None
  }
  self.flush()
  let deadline = self.clock() + timeout_ms
  while self.clock() < deadline {
    for chunk in self.session.app_messages() {
      match @wire.Message::decode(chunk) {
        Ok(reply) => return Some(reply)
        Err(_) => ()
      }
    }
    let left = deadline - self.clock()
    if left <= 0 {
      return None
    }
    if !self.pump(left) {
      return None
    }
    self.session.tick(self.clock())
    self.flush()
  }
  None
}

///|
/// A GET, the common case.
pub async fn SecureClientEndpoint::get(
  self : Self,
  path : String,
  timeout_ms~ : Int32 = 5000,
) -> @wire.Message? {
  let message = @wire.Message::new(
    @wire.Con,
    @wire.Code::get(),
    1,
    b"\x01\x02\x03\x04",
  )
  self.request(message.set_uri_path(path), timeout_ms~)
}
