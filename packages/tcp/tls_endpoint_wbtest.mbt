///|
/// CoAP over TLS, end to end: a real socket, a real handshake, and a frame that
/// only reaches the server after the record layer has decrypted it.
///
/// The server task has to be running before the client connects: `connect`
/// drives the whole handshake and waits for the server's Finished, so a test
/// that connected first would only measure its own timeout.
async test "coap over tls: a GET returns 2.05 through a real handshake" {
  let server = @server.Server::new()
  server.add(
    @server.Resource::new("/hello", fn(_request) {
      @server.Response::text("hello over tls")
    }),
  )
  let psk = b"correct horse battery"
  let listener = TlsServerEndpoint::bind(
    server,
    "127.0.0.1:0",
    psk~,
    hint=b"",
    seed=@crypto.sha256(b"server seed"),
  )
  defer listener.close()
  @async.with_task_group() <| group => {
    let _serving = group.spawn(() => {
      listener.run(
        max_connections=1,
        idle_ms=800,
        max_requests_per_connection=1,
      )
    })
    let client = TlsClientEndpoint::connect(
      listener.local_addr(),
      psk~,
      identity=b"thermostat",
      seed=@crypto.sha256(b"client seed"),
      timeout_ms=4000,
    )
    defer client.close()
    assert_true(client.is_established())
    let reply = match client.get("/hello", timeout_ms=4000) {
      Some(reply) => reply
      None => abort("expected a response over TLS, got nothing")
    }
    assert_eq(reply.code().to_dotted(), "2.05")
    assert_eq(@utf8.decode(reply.payload()), "hello over tls")
    assert_eq(listener.requests(), 1)
    assert_eq(listener.replies(), 1)
  }
}

///|
/// The wrong key must stop at the record layer: the two sides derive different
/// master secrets, so neither Finished verifies and the server never sees a
/// frame.  The server runs first here for the same reason as above — without it
/// this test would pass by timing out, which proves nothing.
async test "coap over tls: a wrong key yields no reply" {
  let server = @server.Server::new()
  server.add(
    @server.Resource::new("/hello", fn(_request) {
      @server.Response::text("hello over tls")
    }),
  )
  let listener = TlsServerEndpoint::bind(
    server,
    "127.0.0.1:0",
    psk=b"correct horse battery",
    hint=b"",
    seed=@crypto.sha256(b"server seed"),
  )
  defer listener.close()
  @async.with_task_group() <| group => {
    let _serving = group.spawn(() => {
      listener.run(max_connections=1, idle_ms=1200)
    })
    let client = TlsClientEndpoint::connect(
      listener.local_addr(),
      psk=b"wrong horse battery",
      identity=b"thermostat",
      seed=@crypto.sha256(b"client seed"),
      timeout_ms=1500,
    )
    defer client.close()
    assert_false(client.is_established())
    let reply = client.get("/hello", timeout_ms=600)
    assert_true(reply is None)
    assert_eq(listener.requests(), 0)
  }
}
