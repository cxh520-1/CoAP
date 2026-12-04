///|
fn block_reply(
  num : Int32,
  more : Bool,
  szx : Int32,
  etag : String,
  payload : Bytes,
) -> @wire.Message {
  let mut msg = @wire.Message::new(
    @wire.Ack,
    @wire.Code::content(),
    0x3001,
    b"\x09",
  )
  msg = msg.add_option(Block::new(num, more, szx).to_option(@wire.OPT_BLOCK2))
  if etag != "" {
    msg = msg.add_option(
      @wire.CoapOption::new(@wire.OPT_ETAG, @utf8.encode(etag)),
    )
  }
  msg.with_payload(payload)
}

///|
fn filler(start : Int32, n : Int32) -> Bytes {
  let out : Array[Byte] = []
  for i in 0..<n {
    out.push(@wire.int_byte(start + i))
  }
  Bytes::from_array(out)
}

///|
test "block2 collector: three blocks reassemble into the original body" {
  let collector = Block2Collector::new()
  let first = collector.push(block_reply(0, true, 0, "T1", filler(0, 16)))
  assert_true(first is Ok(AwaitingMore))
  assert_eq(collector.received(), 16)
  assert_eq(collector.expected_num(), 1)
  assert_eq(@wire.hex_encode(collector.etag()), "5431")
  let second = collector.push(block_reply(1, true, 0, "T1", filler(16, 16)))
  assert_true(second is Ok(AwaitingMore))
  assert_eq(collector.expected_num(), 2)
  match collector.push(block_reply(2, false, 0, "T1", filler(32, 8))) {
    Ok(Complete(body)) => {
      assert_eq(body.length().to_int(), 40)
      assert_eq(@wire.hex_encode(body), @wire.hex_encode(filler(0, 40)))
    }
    Ok(_) => fail("the last block must complete the transfer")
    Err(err) => fail("unexpected error: \{err}")
  }
}

///|
test "block2 collector: a response without Block2 is a whole body" {
  let collector = Block2Collector::new()
  let plain = @wire.Message::new(@wire.Ack, @wire.Code::content(), 1, b"\x09").with_payload(
    filler(0, 5),
  )
  match collector.push(plain) {
    Ok(Complete(body)) => assert_eq(body.length().to_int(), 5)
    _ => fail("a plain response must complete immediately")
  }
}

///|
test "block2 collector: a gap is rejected instead of appended" {
  let collector = Block2Collector::new()
  let _ = collector.push(block_reply(0, true, 0, "T1", filler(0, 16)))
  match collector.push(block_reply(2, false, 0, "T1", filler(32, 16))) {
    Err(UnexpectedBlock(expected, got)) => {
      assert_eq(expected, 1)
      assert_eq(got, 2)
    }
    _ => fail("block 2 after block 0 must be rejected")
  }
  // The buffer still holds exactly the first block, so the transfer can be
  // resumed rather than restarted.
  assert_eq(collector.received(), 16)
}

///|
test "block2 collector: the same block twice is rejected" {
  let collector = Block2Collector::new()
  let _ = collector.push(block_reply(0, true, 0, "T1", filler(0, 16)))
  match collector.push(block_reply(0, true, 0, "T1", filler(0, 16))) {
    Err(UnexpectedBlock(_, got)) => assert_eq(got, 0)
    _ => fail("a repeated block must be rejected")
  }
}

///|
test "block2 collector: a changed ETag aborts the transfer" {
  let collector = Block2Collector::new()
  let _ = collector.push(block_reply(0, true, 0, "T1", filler(0, 16)))
  match collector.push(block_reply(1, false, 0, "T2", filler(16, 16))) {
    Err(RepresentationChanged) => ()
    _ => fail("blocks from two representations must not be concatenated")
  }
}

///|
test "block2 collector: a smaller block size is followed by the collector" {
  let collector = Block2Collector::new()
  let _ = collector.push(block_reply(0, true, 2, "T1", filler(0, 64)))
  assert_eq(collector.szx(), 2)
  // The peer shrinks to 32 bytes; the next offset still comes from the block
  // number, so NUM 2 at SZX 1 starts at byte 64 again.
  let _ = collector.push(block_reply(2, true, 1, "T1", filler(64, 32)))
  assert_eq(collector.received(), 96)
  assert_eq(collector.expected_num(), 3)
}
