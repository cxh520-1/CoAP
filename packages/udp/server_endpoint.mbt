///|
/// A `Server` attached to a UDP socket.
///
/// The library core stays sans-IO: `Server::handle_wire` takes bytes and
/// returns bytes.  This type is the thin shell that puts those bytes on the
/// network, keeps the socket, and counts what happened.  Nothing else moves
/// into it — no resource tree, no timers — so a test can still drive
/// `handle_wire` directly without a socket.
pub struct ServerEndpoint {
  socket : @socket.UdpServer
  server : @server.Server
  mut datagrams : Int32
  mut replies : Int32
}

///|
/// Bind to `addr`: `"127.0.0.1:5683"`, `"[::1]:5683"`, or `"0.0.0.0:0"` to let
/// the kernel pick a port.  The raise covers an unparsable address and a failed
/// bind, both of which the caller has to see rather than retry blindly.
pub async fn ServerEndpoint::bind(
  server : @server.Server,
  addr : String,
) -> Self {
  let socket = @socket.UdpServer(@socket.Addr::parse(addr))
  { socket, server, datagrams: 0, replies: 0, }
}

///|
/// The address actually bound, with the port filled in.  This is how a caller
/// learns where a `:0` bind landed, which is also how the tests get a port on
/// the loopback interface without racing other tests for a fixed one.
pub fn ServerEndpoint::local_addr(self : Self) -> String {
  self.socket.addr.to_string()
}

///|
/// The server behind the socket, for a caller that wants to add resources or
/// send notifications between datagrams.
pub fn ServerEndpoint::server(self : Self) -> @server.Server {
  self.server
}

///|
/// Datagrams received so far, including ones that were dropped as malformed.
pub fn ServerEndpoint::datagrams(self : Self) -> Int32 {
  self.datagrams
}

///|
/// Datagrams answered so far.  A request that the server suppresses on purpose
/// (an empty ACK, `No-Response`, a non-confirmable reply to a non-confirmable
/// request) counts as received but not answered, which is exactly the
/// distinction worth watching in a live deployment.
pub fn ServerEndpoint::replies(self : Self) -> Int32 {
  self.replies
}

///|
/// Stop the socket.  Safe to call from a `defer` while another task is blocked
/// in `serve_once`: the pending receive fails and the loop unwinds.
pub fn ServerEndpoint::close(self : Self) -> Unit {
  self.socket.close()
}

///|
/// Receive at most one datagram and answer it.  Returns `false` when nothing
/// arrived within `timeout_ms`, so a caller can do other work in between.
pub async fn ServerEndpoint::serve_once(
  self : Self,
  timeout_ms~ : Int32 = 1000,
) -> Bool {
  let buffer = FixedArray::make(MAX_DATAGRAM, b'\x00')
  let received = @async.with_timeout_opt(timeout_ms, () => {
    self.socket.recvfrom(buffer)
  })
  match received {
    None => false
    Some((length, peer)) => {
      self.datagrams = self.datagrams + 1
      let datagram = datagram_of(buffer, length)
      self.dispatch(peer, datagram)
      true
    }
  }
}

///|
/// One datagram in, at most one datagram out.  `handle_wire` already decides
/// every protocol question — duplicate detection, observe registration,
/// block-wise reassembly, suppression — so this only has to ship its answer.
async fn ServerEndpoint::dispatch(
  self : Self,
  peer : @socket.Addr,
  datagram : Bytes,
) -> Unit {
  match self.server.handle_wire(peer.to_string(), datagram) {
    Ok(Some(reply)) => {
      self.socket.sendto(reply, peer)
      self.replies = self.replies + 1
    }
    Ok(None) | Err(_) => ()
  }
}

///|
/// Serve datagrams until one of the two stop conditions is met.
///
/// `max_datagrams` counts datagrams consumed, not requests answered: a
/// malformed datagram is consumed and dropped, so a truncated stream of junk
/// cannot keep the loop alive forever.  Zero means "no limit" and is meant for
/// a long-running server; `idle_ms` then ends the loop after that long without
/// traffic, which is what lets a test finish instead of waiting forever for a
/// datagram that will never come.
pub async fn ServerEndpoint::run(
  self : Self,
  max_datagrams~ : Int32 = 0,
  idle_ms~ : Int32 = 0,
) -> Unit {
  let mut served = 0
  while max_datagrams == 0 || served < max_datagrams {
    let waited = if idle_ms == 0 { 60000 } else { idle_ms }
    if self.serve_once(timeout_ms=waited) {
      served = served + 1
    } else if idle_ms != 0 {
      break
    }
  }
}
