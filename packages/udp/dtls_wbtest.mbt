///|
/// CoAP over DTLS, end to end: a real socket, a real handshake with the cookie
/// exchange, and a request that only arrives after the record layer has
/// decrypted it.  The reply travels back through the same association, so both
/// directions are covered by one exchange.
async test "coap over dtls: a GET returns 2.05 through a real association" {
  let server = @server.Server::new()
  server.add(fixed_resource("/sensors/temp", "21.5 C"))
  let psk = b"correct horse battery"
  let endpoint = SecureServerEndpoint::bind(
    server,
    "127.0.0.1:0",
    psk~,
    hint=b"",
    seed=@crypto.sha256(b"server seed"),
  )
  let client = SecureClientEndpoint::connect(
    endpoint.local_addr(),
    psk~,
    identity=b"thermostat",
    seed=@crypto.sha256(b"client seed"),
  )
  defer endpoint.close()
  defer client.close()
  @async.with_task_group() <| group => {
    let _serving = group.spawn(() => endpoint.run(max_datagrams=8, idle_ms=500))
    let reply = match client.get("/sensors/temp", timeout_ms=4000) {
      Some(reply) => reply
      None => abort("expected a response, got nothing: \{client.error()}")
    }
    assert_eq(reply.code().to_dotted(), "2.05")
    assert_eq(@utf8.decode(reply.payload()), "21.5 C")
    assert_eq(endpoint.handshakes(), 1)
    assert_eq(endpoint.replies(), 1)
  }
}

///|
/// A client with the wrong key completes nothing: the server never reaches the
/// established state, so no CoAP message is ever handed to it and no reply can
/// come back.  The interesting part is that the failure is a timeout on the
/// client and a dropped record on the server, not a crash on either side.
async test "coap over dtls: a wrong key yields no reply" {
  let server = @server.Server::new()
  server.add(fixed_resource("/sensors/temp", "21.5 C"))
  let endpoint = SecureServerEndpoint::bind(
    server,
    "127.0.0.1:0",
    psk=b"correct horse battery",
    hint=b"",
    seed=@crypto.sha256(b"server seed"),
  )
  let client = SecureClientEndpoint::connect(
    endpoint.local_addr(),
    psk=b"wrong horse battery",
    identity=b"thermostat",
    seed=@crypto.sha256(b"client seed"),
  )
  defer endpoint.close()
  defer client.close()
  @async.with_task_group() <| group => {
    let _serving = group.spawn(() => endpoint.run(max_datagrams=6, idle_ms=400))
    let reply = client.get("/sensors/temp", timeout_ms=1200)
    assert_true(reply is None)
    assert_eq(endpoint.handshakes(), 0)
    assert_eq(endpoint.replies(), 0)
  }
}
