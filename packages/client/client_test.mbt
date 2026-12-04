///|
/// Black-box smoke test: everything below goes through the published API, the
/// way an application would use it.  The white-box suite can reach into
/// internals, so it would not notice a signature that only works from inside
/// the package.
test "a confirmable exchange completes through the public API" {
  let client = @client.Client::new()
  let request = client.request(@wire.Con, @wire.Code::get(), "/sensors/temp", 0)
  assert_eq(request.message_id(), 0)
  assert_eq(client.pending(), 1)

  // Sans-IO: the caller builds the response and hands it in, no socket.
  let response = @wire.Message::new(
    @wire.Ack,
    @wire.Code::content(),
    request.message_id(),
    request.token(),
  ).with_payload_text("21.5 C")

  match client.on_message(response, 0) {
    @client.ClientEvent::Reply(msg) => {
      assert_eq(msg.code().to_dotted(), "2.05")
      assert_eq(msg.payload().length().to_int(), 6)
    }
    _ => abort("expected a reply for the matching token")
  }
  assert_eq(client.pending(), 0)
}

///|
/// A response whose token belongs to nobody must not be handed to a handler,
/// and must not retire the outstanding exchange either.
test "a foreign token neither matches nor retires the exchange" {
  let client = @client.Client::new()
  let _ = client.request(@wire.Con, @wire.Code::get(), "/a", 0)

  let stray = @wire.Message::new(
    @wire.Ack,
    @wire.Code::content(),
    0,
    b"\xff\xff\xff\xff",
  )
  assert_eq(client.on_message(stray, 0), @client.ClientEvent::Unmatched)
  assert_eq(client.pending(), 1)
}
