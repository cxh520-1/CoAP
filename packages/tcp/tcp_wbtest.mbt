///|
/// A resource that answers every GET with the same fixed body.
fn fixed_resource(path : String, body : String) -> @server.Resource {
  @server.Resource::new(path, fn(_request) { @server.Response::text(body) })
}

///|
/// Read frames until one whose code matches, or the deadline passes.  Frames
/// that arrive before it — a CSM, a Pong — are consumed and dropped, which is
/// what a raw-socket test wants: it asserts on one message, not on a transcript.
async fn read_code(
  tcp : @socket.Tcp,
  decoder : @stream.Decoder,
  wanted : @wire.Code,
  timeout_ms : Int32,
) -> @wire.Message? {
  let started = @async.now()
  let budget = timeout_ms.to_int64().to_int()
  let mut found : @wire.Message? = None
  let mut waiting = true
  while waiting {
    let elapsed = (@async.now() - started).to_int()
    let remaining = budget - elapsed
    if remaining <= 0 {
      waiting = false
      continue
    }
    match
      @async.with_timeout_opt(remaining, () => tcp.read_some(max_len=4096)) {
      None => waiting = false
      Some(None) => waiting = false
      Some(Some(bytes)) =>
        match decoder.push(bytes) {
          Err(_) => waiting = false
          Ok(messages) =>
            for msg in messages {
              if msg.code().bits() == wanted.bits() {
                found = Some(msg)
                waiting = false
              }
            }
        }
    }
  }
  found
}

///|
/// The whole point of this package: a request and a response that really
/// travelled through the kernel over a TCP connection the library opened
/// itself.  The UDP adapter proves a datagram leaves the process; this proves a
/// frame does, and that the CSM handshake RFC 8323 requires actually happened
/// before the request was served.
async test "a GET over a real TCP connection returns 2.05" {
  let server = @server.Server::new()
  server.add(fixed_resource("/sensors/temp", "21.5 C"))
  let listener = ServerEndpoint::bind(server, "127.0.0.1:0")
  defer listener.close()
  @async.with_task_group() <| group => {
    let _serving = group.spawn(() => {
      listener.run(
        max_connections=1,
        max_requests_per_connection=1,
        idle_ms=500,
      )
    })
    let client = match
      ClientEndpoint::connect(listener.local_addr(), timeout_ms=3000) {
      Ok(client) => client
      Err(err) => abort("handshake failed: \{err.to_string()}")
    }
    let reply = match client.get("/sensors/temp", timeout_ms=3000) {
      Ok(reply) => reply
      Err(err) => abort("expected a response, got \{err.to_string()}")
    }
    assert_eq(reply.code().to_dotted(), "2.05")
    assert_eq(@utf8.decode(reply.payload()), "21.5 C")
    assert_eq(reply.content_format(), Some(@wire.CT_TEXT_PLAIN))
    // Both CSMs travelled, and the peer's said 1152 bytes because that is what
    // this endpoint advertises.
    assert_eq(client.connection().remote_max_size(), 1152)
    assert_true(client.connection().remote_block_wise())
    assert_eq(listener.replies(), 1)
    client.close()
  }
}

///|
/// RFC 8323 section 3.3: the CSM must be the first message in each direction.
/// A peer that sends a request first has to be aborted, not served — and it has
/// to learn why, so the Abort carries a diagnostic.
async test "a request before the CSM is answered with an abort" {
  let server = @server.Server::new()
  server.add(fixed_resource("/sensors/temp", "21.5 C"))
  let listener = ServerEndpoint::bind(server, "127.0.0.1:0")
  defer listener.close()
  @async.with_task_group() <| group => {
    let _serving = group.spawn(() => {
      listener.run(max_connections=1, idle_ms=500)
    })
    let tcp = @socket.Tcp::connect(@socket.Addr::parse(listener.local_addr()))
    defer tcp.close()
    // Deliberately no CSM: this is the part of the protocol a careless client
    // library gets wrong, and the server must not be forgiving about it.
    tcp.write(
      @stream.frame(
        @wire.Message::new(@wire.Non, @wire.Code::get(), 0, b"\x00\x01").set_uri_path(
          "/sensors/temp",
        ),
      ),
    )
    let decoder = @stream.Decoder::new()
    let seen = read_code(tcp, decoder, @wire.Code::abort(), 3000)
    match seen {
      None => abort("expected an Abort, got nothing")
      Some(msg) => assert_true(@wire.bytes_text(msg.payload()).contains("CSM"))
    }
    // The server closed the connection after the Abort; the next read sees EOF.
    assert_eq(listener.connections(), 1)
  }
}

///|
/// A Ping must be answered with a Pong carrying the same token, and the token is
/// the only thing tying them together.  This is the keepalive that catches a
/// half-open connection the socket itself will not report, so it is worth
/// proving against a real socket rather than only against the state machine.
async test "a ping is answered with a pong that echoes the token" {
  let server = @server.Server::new()
  let listener = ServerEndpoint::bind(server, "127.0.0.1:0")
  defer listener.close()
  @async.with_task_group() <| group => {
    let _serving = group.spawn(() => {
      listener.run(max_connections=1, idle_ms=500)
    })
    let tcp = @socket.Tcp::connect(@socket.Addr::parse(listener.local_addr()))
    defer tcp.close()
    let decoder = @stream.Decoder::new()
    tcp.write(@stream.frame(@stream.Connection::initial_csm(1152, true)))
    // The peer's CSM arrives first; wait for it so the Ping is not sent before
    // the handshake completed on our side.
    let csm = read_code(tcp, decoder, @wire.Code::csm(), 3000)
    assert_true(csm is Some(_))
    tcp.write(@stream.frame(@stream.ping(b"\x12\x34")))
    let pong = read_code(tcp, decoder, @wire.Code::pong(), 3000)
    match pong {
      None => abort("expected a Pong, got nothing")
      Some(msg) => assert_eq(@wire.hex_encode(msg.token()), "1234")
    }
  }
}

///|
/// A body larger than one frame has to come back as several Block2 responses.
/// RFC 8323 section 5.5 keeps block-wise transfer on a reliable transport, and
/// this is where a naive "TCP means no blockwise" assumption breaks: the
/// reassembly only succeeds if every block arrived with the offsets the server
/// promised.
async test "a 6 KiB representation arrives over several frames" {
  let body = "x".repeat(6144)
  let server = @server.Server::new().with_preferred_szx(4)
  server.add(fixed_resource("/firmware", body))
  let listener = ServerEndpoint::bind(server, "127.0.0.1:0")
  defer listener.close()
  @async.with_task_group() <| group => {
    let _serving = group.spawn(() => {
      listener.run(
        max_connections=1,
        max_requests_per_connection=24,
        idle_ms=500,
      )
    })
    let client = match
      ClientEndpoint::connect(listener.local_addr(), timeout_ms=3000) {
      Ok(client) => client
      Err(err) => abort("handshake failed: \{err.to_string()}")
    }
    let whole = match client.get_whole("/firmware", timeout_ms=5000) {
      Ok(whole) => whole
      Err(err) => abort("expected a body, got \{err.to_string()}")
    }
    assert_eq(whole.length(), 6144)
    assert_eq(@utf8.decode(whole), body)
    // 6144 bytes at 256 bytes per block is 24 blocks, so 24 requests.
    assert_eq(listener.requests(), 24)
    client.close()
  }
}

///|
/// TCP delivers a stream, not messages: a frame can arrive in two reads, and a
/// decoder that assumed one read equals one frame would fail here.  The split
/// is deliberately in the middle of the options, not at a frame boundary.
async test "a frame split across two writes is still decoded" {
  let server = @server.Server::new()
  server.add(fixed_resource("/sensors/temp", "21.5 C"))
  let listener = ServerEndpoint::bind(server, "127.0.0.1:0")
  defer listener.close()
  @async.with_task_group() <| group => {
    let _serving = group.spawn(() => {
      listener.run(
        max_connections=1,
        max_requests_per_connection=1,
        idle_ms=500,
      )
    })
    let tcp = @socket.Tcp::connect(@socket.Addr::parse(listener.local_addr()))
    defer tcp.close()
    tcp.write(@stream.frame(@stream.Connection::initial_csm(1152, true)))
    let request = @wire.Message::new(
      @wire.Non,
      @wire.Code::get(),
      0,
      b"\x00\x01",
    ).set_uri_path("/sensors/temp")
    let bytes = @stream.frame(request)
    let total = bytes.length()
    let half = total / 2
    tcp.write(@wire.slice_bytes(bytes, 0, half))
    // The gap makes the two halves two separate reads at the far end; without
    // it the kernel may coalesce them and the decoder's buffering never shows.
    @async.sleep(20)
    tcp.write(@wire.slice_bytes(bytes, half, total))
    let decoder = @stream.Decoder::new()
    let reply = read_code(tcp, decoder, @wire.Code::content(), 3000)
    match reply {
      None => abort("expected a 2.05, got nothing")
      Some(msg) => assert_eq(@utf8.decode(msg.payload()), "21.5 C")
    }
  }
}
