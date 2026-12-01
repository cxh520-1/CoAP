///|
test "default parameters match the RFC 7252 table" {
  let params = Parameters::default()
  assert_eq(params.ack_timeout, 2000)
  assert_eq(params.max_retransmit, 4)
  // MAX_TRANSMIT_SPAN = 45 s
  assert_eq(params.max_transmit_span(), 45000)
  // MAX_TRANSMIT_WAIT = 93 s
  assert_eq(params.max_transmit_wait(), 93000)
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
  let event = client.on_message(response)
  match event {
    Reply(msg) => assert_eq(msg.code().to_dotted(), "2.05")
    _ => abort("expected a reply")
  }
  assert_eq(client.pending(), 0)
  // A duplicate of the same response is unmatched now.
  assert_eq(client.on_message(response), Unmatched)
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
  assert_eq(client.on_message(bogus), Unmatched)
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
  assert_eq(client.on_message(ack), Acknowledged)
  // Much later than the deadline: an acknowledged exchange is not resent.
  let actions = client.tick(60000)
  assert_eq(actions.length().to_int(), 0)
  let response = @wire.Message::new(
    @wire.Con,
    @wire.Code::content(),
    0x7777,
    request.token(),
  )
  match client.on_message(response) {
    Reply(_) => ()
    _ => abort("separate response must match on the token")
  }
  assert_eq(client.pending(), 0)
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
  assert_eq(client.on_message(rst), Reset)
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
  match client.on_message(first) {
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
  match client.on_message(second) {
    Reply(msg) => assert_eq(msg.uint_option(@wire.OPT_OBSERVE), Some(1))
    _ => abort("second notification must match")
  }
}

///|
test "block2 helper adds a well formed block option" {
  let client = Client::new()
  let request = client.request(@wire.Con, @wire.Code::get(), "/blob", 0)
  let with_block = Client::with_block2(request, 2, 4)
  let opt = with_block.option(@wire.OPT_BLOCK2).unwrap()
  assert_eq(@wire.hex_encode(opt.value()), "24")
}
