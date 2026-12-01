///|
fn get_with_observe(value : Int32?) -> @wire.Message {
  let msg = @wire.Message::new(@wire.Con, @wire.Code::get(), 1, b"\xaa").set_uri_path(
    "/sensors/temp",
  )
  match value {
    None => msg
    Some(v) => msg.add_option(@wire.CoapOption::uint(@wire.OPT_OBSERVE, v))
  }
}

///|
test "request observe option is interpreted per RFC 7641" {
  assert_eq(request_action(get_with_observe(None)), NotObserved)
  assert_eq(request_action(get_with_observe(Some(0))), Register)
  assert_eq(request_action(get_with_observe(Some(1))), Deregister)
  // Values other than 0 and 1 must not create a subscription.
  assert_eq(request_action(get_with_observe(Some(2))), NotObserved)
}

///|
test "sequence numbers compare modulo 2^24" {
  // Normal forward progress.
  assert_true(is_newer(1, 0, 2, 1))
  assert_true(is_newer(100, 0, 101, 1))
  // Replay of an older notification is not fresh.
  assert_true(!is_newer(2, 0, 1, 1))
  assert_true(!is_newer(5, 0, 5, 1))
  // Wrap around from the maximum to zero is fresh: 0 is "after" 2^24-1.
  assert_true(is_newer(SEQ_MODULUS - 1, 0, 0, 1))
  // A jump of exactly half the modulus is ambiguous, hence not fresh.
  assert_true(!is_newer(0, 0, SEQ_MODULUS / 2, 1))
  // A very old value suddenly arriving is stale.
  assert_true(!is_newer(SEQ_MODULUS - 1, 0, SEQ_MODULUS / 2, 1))
}

///|
test "the 128 second window overrides sequence ordering" {
  // Same sequence number, but 129 seconds later: fresh by the clock rule.
  assert_true(is_newer(7, 0, 7, FRESHNESS_WINDOW + 1))
  // Exactly 128 seconds later is not enough on its own.
  assert_true(!is_newer(7, 0, 7, FRESHNESS_WINDOW))
  // A stale sequence number is still stale inside the window.
  assert_true(!is_newer(9, 100, 3, 120))
}

///|
test "registry stores one subscription per token and replaces on re-register" {
  let registry = Registry::new()
  let _ = registry.subscribe("/sensors/temp", "192.0.2.1:5683", b"\x01", 0)
  assert_eq(registry.len(), 1)
  let _ = registry.subscribe("/sensors/temp", "192.0.2.1:5683", b"\x01", 0)
  assert_eq(registry.len(), 1)
  let _ = registry.subscribe("/sensors/temp", "192.0.2.1:5683", b"\x02", 0)
  assert_eq(registry.len(), 2)
  let _ = registry.subscribe("/sensors/temp", "192.0.2.2:5683", b"\x01", 0)
  assert_eq(registry.len(), 3)
}

///|
test "unsubscribe removes exactly one observer" {
  let registry = Registry::new()
  let _ = registry.subscribe("/a", "peer-1", b"\x01", 0)
  let _ = registry.subscribe("/a", "peer-2", b"\x01", 0)
  assert_true(registry.unsubscribe("/a", "peer-1", b"\x01"))
  assert_eq(registry.len(), 1)
  assert_true(!registry.unsubscribe("/a", "peer-1", b"\x01"))
  assert_eq(registry.of_path("/a").length().to_int(), 1)
}

///|
test "touch advances only the observers of one path" {
  let registry = Registry::new()
  let _ = registry.subscribe("/a", "peer-1", b"\x01", 10)
  let _ = registry.subscribe("/b", "peer-2", b"\x01", 20)
  let touched = registry.touch("/a", 1000)
  assert_eq(touched.length().to_int(), 1)
  assert_eq(touched[0].seq(), 11)
  let others = registry.of_path("/b")
  assert_eq(others[0].seq(), 20)
}

///|
test "notification keeps the request token and carries the new sequence" {
  let registry = Registry::new()
  let _ = registry.subscribe("/a", "peer", b"\xde\xad", 41)
  let touched = registry.touch("/a", 5)
  let note = notification(
    touched[0],
    @wire.Non,
    @wire.Code::content(),
    0x4242,
    @wire.hex_decode("414243").unwrap(),
  )
  assert_eq(note.token().length().to_int(), 2)
  assert_eq(@wire.hex_encode(note.token()), "dead")
  assert_eq(note.uint_option(@wire.OPT_OBSERVE), Some(42))
  assert_eq(is_notification(note), true)
  let wire = note.encode().unwrap()
  let decoded = @wire.Message::decode(wire).unwrap()
  assert_eq(@wire.hex_encode(decoded.payload()), "414243")
  assert_eq(decoded.typ(), @wire.Non)
}

///|
test "drop_path clears a resource without touching its neighbours" {
  let registry = Registry::new()
  let _ = registry.subscribe("/a", "p1", b"\x01", 0)
  let _ = registry.subscribe("/a", "p2", b"\x01", 0)
  let _ = registry.subscribe("/b", "p3", b"\x01", 0)
  assert_eq(registry.drop_path("/a"), 2)
  assert_eq(registry.len(), 1)
  assert_eq(registry.of_path("/b").length().to_int(), 1)
}
