///|
test "default parameters match the RFC 7252 table" {
  let params = Parameters::default()
  assert_eq(params.ack_timeout, 2000)
  assert_eq(params.max_retransmit, 4)
  // MAX_TRANSMIT_SPAN = 45 s
  assert_eq(params.max_transmit_span(), 45000)
  // MAX_TRANSMIT_WAIT = 93 s
  assert_eq(params.max_transmit_wait(), 93000)
  // EXCHANGE_LIFETIME = 247 s, NSTART = 1
  assert_eq(params.exchange_lifetime, 247000)
  assert_eq(params.nstart, 1)
}

///|
test "request allocates increasing message ids and four byte tokens" {
  let client = Client::new()
  let a = client.request(@wire.Con, @wire.Code::get(), "/a", 0)
  let b = client.request(@wire.Con, @wire.Code::get(), "/b", 0)
  assert_eq(a.message_id(), 0)
  assert_eq(b.message_id(), 1)
  assert_eq(a.token().length().to_int(), 4)
  assert_true(@wire.hex_encode(a.token()) != @wire.hex_encode(b.token()))
  assert_eq(client.pending(), 2)
}

///|
test "response matches the request token and retires the exchange" {
  let client = Client::new()
  let request = client.request(@wire.Con, @wire.Code::get(), "/a", 0)
  let response = @wire.Message::new(
    @wire.Ack,
    @wire.Code::content(),
    request.message_id(),
    request.token(),
  ).with_payload(@wire.hex_decode("6869").unwrap())
  let event = client.on_message(response, 0)
  match event {
    Reply(msg) => assert_eq(msg.code().to_dotted(), "2.05")
    _ => abort("expected a reply")
  }
  assert_eq(client.pending(), 0)
  // A duplicate of the same response is unmatched now.
  assert_eq(client.on_message(response, 0), Unmatched)
}

///|
test "response with a foreign token is unmatched" {
  let client = Client::new()
  let _ = client.request(@wire.Con, @wire.Code::get(), "/a", 0)
  let bogus = @wire.Message::new(
    @wire.Ack,
    @wire.Code::content(),
    0,
    b"\xff\xff\xff\xff",
  )
  assert_eq(client.on_message(bogus, 0), Unmatched)
  assert_eq(client.pending(), 1)
}

///|
test "empty ACK stops retransmission until the separate response arrives" {
  let client = Client::new()
  let request = client.request(@wire.Con, @wire.Code::get(), "/a", 0)
  let ack = @wire.Message::new(
    @wire.Ack,
    @wire.Code::empty_message(),
    request.message_id(),
    b"",
  )
  assert_eq(client.on_message(ack, 0), Acknowledged)
  // Much later than the retransmission deadline: an acknowledged exchange is
  // not resent.
  let actions = client.tick(60000)
  assert_eq(actions.length().to_int(), 0)
  let response = @wire.Message::new(
    @wire.Con,
    @wire.Code::content(),
    0x7777,
    request.token(),
  )
  match client.on_message(response, 60000) {
    Reply(_) => ()
    _ => abort("separate response must match on the token")
  }
  assert_eq(client.pending(), 0)
}

///|
test "an acknowledged exchange that is never answered expires after 247 s" {
  let client = Client::new()
  let request = client.request(@wire.Con, @wire.Code::get(), "/a", 0)
  let ack = @wire.Message::new(
    @wire.Ack,
    @wire.Code::empty_message(),
    request.message_id(),
    b"",
  )
  assert_eq(client.on_message(ack, 0), Acknowledged)
  // One millisecond before EXCHANGE_LIFETIME the exchange is still pending.
  assert_eq(client.tick(246999).length().to_int(), 0)
  assert_eq(client.pending(), 1)
  let actions = client.tick(247000)
  assert_eq(actions.length().to_int(), 1)
  match actions[0] {
    TimedOut(token) =>
      assert_eq(@wire.hex_encode(token), @wire.hex_encode(request.token()))
    _ => abort("expected a timeout, not a retransmission")
  }
  // The exchange is gone, so a late response no longer matches.
  assert_eq(client.pending(), 0)
  let late = @wire.Message::new(
    @wire.Con,
    @wire.Code::content(),
    0x7777,
    request.token(),
  )
  assert_eq(client.on_message(late, 247001), Unmatched)
}

///|
test "reset cancels the exchange" {
  let client = Client::new()
  let request = client.request(@wire.Con, @wire.Code::get(), "/a", 0)
  let rst = @wire.Message::new(
    @wire.Rst,
    @wire.Code::empty_message(),
    request.message_id(),
    b"",
  )
  assert_eq(client.on_message(rst, 0), Reset)
  assert_eq(client.pending(), 0)
}

///|
test "retransmission doubles the timeout and gives up after MAX_RETRANSMIT" {
  let client = Client::new()
  let request = client.request(@wire.Con, @wire.Code::get(), "/a", 0)
  let mut now = 0
  let mut sends = 1
  let mut timeouts = 0
  // First tick before any deadline must do nothing.
  assert_eq(client.tick(1).length().to_int(), 0)
  let mut rounds = 0
  while rounds < 12 {
    let actions = client.tick(now + 30000)
    now = now + 30000
    for action in actions {
      match action {
        Retransmit(msg) => {
          sends = sends + 1
          assert_eq(msg.message_id(), request.message_id())
          assert_eq(
            @wire.hex_encode(msg.token()),
            @wire.hex_encode(request.token()),
          )
        }
        TimedOut(_) => timeouts = timeouts + 1
        Send(_) => abort("an unacknowledged exchange is not queued")
      }
    }
    rounds = rounds + 1
  }
  // One original plus four retransmissions, then a timeout.
  assert_eq(sends, 5)
  assert_eq(timeouts, 1)
  assert_eq(client.pending(), 0)
}

///|
test "a second confirmable request waits for the NSTART slot" {
  let client = Client::new()
  let first = client.request(@wire.Con, @wire.Code::get(), "/a", 0)
  let second = client.request(@wire.Con, @wire.Code::get(), "/b", 0)
  // One CON in flight, NSTART is 1, so the second one is queued.
  assert_eq(client.in_flight(), 1)
  assert_eq(client.pending(), 2)
  assert_eq(client.tick(0).length().to_int(), 0)
  // The first response frees the slot; the next tick releases the second.
  let response = @wire.Message::new(
    @wire.Ack,
    @wire.Code::content(),
    first.message_id(),
    first.token(),
  )
  assert_true(client.on_message(response, 10) is Reply(_))
  let actions = client.tick(10)
  assert_eq(actions.length().to_int(), 1)
  match actions[0] {
    Send(msg) => assert_eq(msg.message_id(), second.message_id())
    _ => abort("expected the queued request to be released")
  }
  assert_eq(client.in_flight(), 1)
}

///|
test "non confirmable requests never queue" {
  let client = Client::new()
  let _ = client.request(@wire.Con, @wire.Code::get(), "/a", 0)
  let _ = client.request(@wire.Non, @wire.Code::get(), "/b", 0)
  let _ = client.request(@wire.Non, @wire.Code::get(), "/c", 0)
  // Only the CON occupies a slot.
  assert_eq(client.in_flight(), 1)
  assert_eq(client.tick(0).length().to_int(), 0)
}

///|
test "observing exchange survives later notifications" {
  let client = Client::new()
  let request = client.observe("/sensors/temp", 0)
  assert_eq(request.uint_option(@wire.OPT_OBSERVE), Some(0))
  let first = @wire.Message::new(
    @wire.Ack,
    @wire.Code::content(),
    request.message_id(),
    request.token(),
  ).add_option(@wire.CoapOption::uint(@wire.OPT_OBSERVE, 0))
  match client.on_message(first, 0) {
    Reply(_) => ()
    _ => abort("first notification must match")
  }
  assert_eq(client.pending(), 1)
  // The registration response was an ACK, so nothing is left to retransmit.
  assert_eq(client.tick(120000).length().to_int(), 0)
  let second = @wire.Message::new(
      @wire.Non,
      @wire.Code::content(),
      0x9000,
      request.token(),
    )
    .add_option(@wire.CoapOption::uint(@wire.OPT_OBSERVE, 1))
    .with_payload(@wire.hex_decode("32322e30").unwrap())
  match client.on_message(second, 30000) {
    Reply(msg) => assert_eq(msg.uint_option(@wire.OPT_OBSERVE), Some(1))
    _ => abort("second notification must match")
  }
}

///|
test "a reordered notification is dropped as stale" {
  let client = Client::new()
  let request = client.observe("/sensors/temp", 0)
  let first = @wire.Message::new(
    @wire.Ack,
    @wire.Code::content(),
    request.message_id(),
    request.token(),
  ).add_option(@wire.CoapOption::uint(@wire.OPT_OBSERVE, 5))
  match client.on_message(first, 1000) {
    Reply(_) => ()
    _ => abort("the first notification is always fresh")
  }
  // Sequence 4 arrives after 5: RFC 7641 section 3.4 says drop it.
  let older = @wire.Message::new(
    @wire.Non,
    @wire.Code::content(),
    0x9001,
    request.token(),
  ).add_option(@wire.CoapOption::uint(@wire.OPT_OBSERVE, 4))
  assert_eq(client.on_message(older, 2000), Stale)
  // Sequence 6 is newer again.
  let newer = @wire.Message::new(
    @wire.Non,
    @wire.Code::content(),
    0x9002,
    request.token(),
  ).add_option(@wire.CoapOption::uint(@wire.OPT_OBSERVE, 6))
  assert_true(client.on_message(newer, 3000) is Reply(_))
  // A duplicate of the last one is stale too.
  assert_eq(client.on_message(newer, 4000), Stale)
}

///|
test "cancelling an observation returns a reset that quotes the notification" {
  let client = Client::new()
  let request = client.observe("/sensors/temp", 0)
  let note = @wire.Message::new(
    @wire.Non,
    @wire.Code::content(),
    0x4321,
    request.token(),
  ).add_option(@wire.CoapOption::uint(@wire.OPT_OBSERVE, 1))
  assert_true(client.on_message(note, 0) is Reply(_))
  let rst = client.cancel_observe(request.token()).unwrap()
  assert_eq(rst.typ(), @wire.Rst)
  assert_eq(rst.message_id(), 0x4321)
  // A Reset is an empty message: no token, no options, no payload.
  assert_eq(rst.token().length().to_int(), 0)
  assert_eq(rst.options().length().to_int(), 0)
  assert_eq(rst.payload().length().to_int(), 0)
  assert_eq(client.pending(), 0)
  // Cancelling twice is a no-op.
  assert_true(client.cancel_observe(request.token()) is None)
}

///|
test "block2 helper adds a well formed block option" {
  let client = Client::new()
  let request = client.request(@wire.Con, @wire.Code::get(), "/blob", 0)
  let with_block = Client::with_block2(request, 2, 4)
  let opt = with_block.option(@wire.OPT_BLOCK2).unwrap()
  assert_eq(@wire.hex_encode(opt.value()), "24")
}

///|
test "deregistering sends GET with Observe 1 and reuses the observation token" {
  let client = Client::new()
  let registration = client.observe("/sensors/temp", 0)
  let note = @wire.Message::new(
    @wire.Non,
    @wire.Code::content(),
    0x4321,
    registration.token(),
  ).add_option(@wire.CoapOption::uint(@wire.OPT_OBSERVE, 1))
  assert_true(client.on_message(note, 0) is Reply(_))
  let out = client.deregister("/sensors/temp", registration.token(), 10)
  assert_eq(out.code().to_dotted(), "0.01")
  assert_eq(out.uint_option(@wire.OPT_OBSERVE), Some(1))
  assert_eq(
    @wire.hex_encode(out.token()),
    @wire.hex_encode(registration.token()),
  )
  assert_eq(out.uri_path(), "/sensors/temp")
  // One exchange: the deregistration itself, no leftover observation.
  assert_eq(client.pending(), 1)
  let reply = @wire.Message::new(
    @wire.Ack,
    @wire.Code::content(),
    out.message_id(),
    out.token(),
  )
  assert_true(client.on_message(reply, 20) is Reply(_))
  assert_eq(client.pending(), 0)
}

///|
test "a confirmable separate response gets an empty acknowledgement" {
  let client = Client::new()
  let request = client.request(@wire.Con, @wire.Code::get(), "/a", 0)
  let ack = @wire.Message::new(
    @wire.Ack,
    @wire.Code::empty_message(),
    request.message_id(),
    b"",
  )
  assert_eq(client.on_message(ack, 0), Acknowledged)
  let separate = @wire.Message::new(
    @wire.Con,
    @wire.Code::content(),
    0x7777,
    request.token(),
  )
  assert_true(client.on_message(separate, 10) is Reply(_))
  let out = Client::acknowledge(separate).unwrap()
  assert_eq(out.typ(), @wire.Ack)
  assert_eq(out.message_id(), 0x7777)
  assert_eq(out.code().bits(), 0)
  // RFC 7252 section 4.2: an empty message carries nothing.
  assert_eq(out.token().length().to_int(), 0)
  assert_eq(out.options().length().to_int(), 0)
  assert_eq(out.payload().length().to_int(), 0)
  // A NON notification and a piggybacked ACK need no further acknowledgement.
  let non = @wire.Message::new(@wire.Non, @wire.Code::content(), 1, b"")
  assert_true(Client::acknowledge(non) is None)
  let piggyback = @wire.Message::new(@wire.Ack, @wire.Code::content(), 2, b"")
  assert_true(Client::acknowledge(piggyback) is None)
}

///|
test "a non confirmable request is never retransmitted" {
  let client = Client::new()
  let request = client.request(@wire.Non, @wire.Code::get(), "/a", 0)
  // No confirmable message is in flight, so nothing is queued either.
  assert_eq(client.in_flight(), 0)
  // Well past every retransmission deadline: nothing goes out again.
  assert_eq(client.tick(30000).length().to_int(), 0)
  assert_eq(client.pending(), 1)
  // The exchange still ends: an answer may simply never come.
  let actions = client.tick(247000)
  assert_eq(actions.length().to_int(), 1)
  match actions[0] {
    TimedOut(token) =>
      assert_eq(@wire.hex_encode(token), @wire.hex_encode(request.token()))
    _ => abort("a NON exchange must expire, not be resent")
  }
  assert_eq(client.pending(), 0)
}

///|
test "block2 fetch: its own token, its own block number" {
  let client = Client::new()
  let observe = client.observe("/big", 0)
  assert_eq(@wire.hex_encode(observe.token()), "00000000")
  // RFC 7959 section 2.6: the requests that pull the remaining blocks cannot
  // reuse the token of the observation relationship.
  let fetch = Client::block_request(client, "/big", 1, 6, 0)
  assert_eq(@wire.hex_encode(fetch.token()), "00000001")
  assert_eq(fetch.message_id(), 1)
  assert_false(fetch.has_option(@wire.OPT_OBSERVE))
  // NUM 1 at SZX 6 is 0x16 on the wire: 0001 0110.
  assert_eq(fetch.uint_option(@wire.OPT_BLOCK2), Some(0x16))
  // Both are registered as exchanges, so both responses can be matched.
  assert_eq(client.pending(), 2)
}
