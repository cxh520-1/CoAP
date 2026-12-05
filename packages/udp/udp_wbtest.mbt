///|
/// A resource that answers every GET with the same fixed body.
fn fixed_resource(path : String, body : String) -> @server.Resource {
  @server.Resource::new(path, fn(_request) { @server.Response::text(body) })
}

///|
/// The whole point of this package: a request and a response that really
/// travelled through the kernel, on the loopback interface, over a socket the
/// library opened itself.  Everything else in the repository proves the bytes
/// are right; this proves the bytes leave the process.
async test "a GET over a real socket returns 2.05" {
  let server = @server.Server::new()
  server.add(fixed_resource("/sensors/temp", "21.5 C"))
  let listener = ServerEndpoint::bind(server, "127.0.0.1:0")
  let client = ClientEndpoint::connect(listener.local_addr())
  defer listener.close()
  defer client.close()
  @async.with_task_group() <| group => {
    let _serving = group.spawn(() => listener.run(max_datagrams=1, idle_ms=500))
    let reply = match client.get("/sensors/temp", timeout_ms=3000) {
      Ok(reply) => reply
      Err(err) => abort("expected a response, got \{err.to_string()}")
    }
    assert_eq(reply.code().to_dotted(), "2.05")
    assert_eq(@utf8.decode(reply.payload()), "21.5 C")
    assert_eq(reply.content_format(), Some(@wire.CT_TEXT_PLAIN))
    assert_eq(listener.replies(), 1)
  }
}

///|
/// A datagram that is not CoAP must not take the server down and must not be
/// answered: the peer that sent it either cannot parse our 4.00 or is probing
/// us, and RFC 7252 section 4.2 says to ignore what cannot be processed.  The
/// next well-formed request still has to be served.
async test "a malformed datagram is dropped and the server keeps serving" {
  let server = @server.Server::new()
  server.add(fixed_resource("/sensors/temp", "21.5 C"))
  let listener = ServerEndpoint::bind(server, "127.0.0.1:0")
  let stranger = @socket.UdpClient(@socket.Addr::parse(listener.local_addr()))
  let client = ClientEndpoint::connect(listener.local_addr())
  defer stranger.close()
  defer listener.close()
  defer client.close()
  stranger.send(b"\xff\xff\xff\xff not a coap message")
  @async.with_task_group() <| group => {
    let _serving = group.spawn(() => listener.run(max_datagrams=2, idle_ms=500))
    let reply = match client.get("/sensors/temp", timeout_ms=3000) {
      Ok(reply) => reply
      Err(err) => abort("expected a response, got \{err.to_string()}")
    }
    assert_eq(reply.code().to_dotted(), "2.05")
    assert_eq(listener.datagrams(), 2)
    assert_eq(listener.replies(), 1)
  }
}

///|
/// A body larger than one datagram has to come back as several Block2
/// responses, each a separate exchange with its own token.  This is the case
/// a caller cannot fake: the reassembly only succeeds if every block really
/// arrived, in order, with the offsets the server promised.
async test "a 6 KiB representation arrives over several datagrams" {
  let body = "x".repeat(6144)
  let server = @server.Server::new().with_preferred_szx(4)
  server.add(fixed_resource("/firmware", body))
  let listener = ServerEndpoint::bind(server, "127.0.0.1:0")
  let client = ClientEndpoint::connect(listener.local_addr())
  defer listener.close()
  defer client.close()
  @async.with_task_group() <| group => {
    let _serving = group.spawn(() => listener.run(idle_ms=500))
    let whole = match client.get_whole("/firmware", timeout_ms=3000) {
      Ok(whole) => whole
      Err(err) => abort("expected a body, got \{err.to_string()}")
    }
    assert_eq(whole.length(), 6144)
    assert_eq(@utf8.decode(whole), body)
    // 6144 bytes at 256 bytes per block is 24 blocks, so 24 requests: one for
    // the first block and one for each of the remaining 23.
    assert_eq(listener.datagrams(), 24)
  }
}
