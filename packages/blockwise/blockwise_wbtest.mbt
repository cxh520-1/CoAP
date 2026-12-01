///|
fn body_of(text : String) -> Bytes {
  @utf8.encode(text)
}

///|
fn repeat_byte(b : Byte, n : Int32) -> Bytes {
  let arr : Array[Byte] = []
  for _ in 0..<n {
    arr.push(b)
  }
  Bytes::from_array(arr)
}

///|
test "block size classes map to 16..1024 bytes" {
  assert_eq(Block::new(0, false, 0).size(), 16)
  assert_eq(Block::new(0, false, 4).size(), 256)
  assert_eq(Block::new(0, false, 6).size(), 1024)
  assert_eq(szx_for_size(256), 4)
  assert_eq(szx_for_size(1000), 5)
  assert_eq(szx_for_size(1024), 6)
  assert_eq(szx_for_size(8), 0)
  // A single block covering the whole body rounds up to the next size class.
  assert_eq(Block::whole(1000).size(), 1024)
  assert_eq(Block::whole(1).size(), 16)
}

///|
test "block option roundtrips through the wire option" {
  let cases = [
    Block::new(0, false, 6),
    Block::new(1, true, 4),
    Block::new(0xFFFFF, true, 0),
    Block::new(17, false, 2),
  ]
  for block in cases {
    let opt = block.to_option(@wire.OPT_BLOCK1)
    let msg = @wire.Message::new(@wire.Con, @wire.Code::put(), 1, b"").add_option(
      opt,
    )
    let decoded = Block::from_message(msg, @wire.OPT_BLOCK1).unwrap()
    match decoded {
      Some(back) => {
        assert_eq(back.num(), block.num())
        assert_eq(back.more(), block.more())
        assert_eq(back.szx(), block.szx())
      }
      None => abort("block option disappeared")
    }
  }
}

///|
test "block option uses the minimal number of bytes" {
  // num=0, more=false, szx=6 -> 0x06 -> one byte
  assert_eq(hex_of(Block::new(0, false, 6).to_option(@wire.OPT_BLOCK2)), "06")
  // num=1, more=true, szx=6 -> 0x1E -> one byte
  assert_eq(hex_of(Block::new(1, true, 6).to_option(@wire.OPT_BLOCK2)), "1e")
  // num=16, more=false, szx=0 -> 0x100 -> two bytes
  assert_eq(
    hex_of(Block::new(16, false, 0).to_option(@wire.OPT_BLOCK2)),
    "0100",
  )
  // num=1, more=false, szx=0 -> 0x010 -> two bytes, leading zero kept
  assert_eq(hex_of(Block::new(1, false, 0).to_option(@wire.OPT_BLOCK2)), "10")
  // num=0xFFFFF, more=true, szx=0 -> 0xFFFFF8 -> three bytes
  assert_eq(
    hex_of(Block::new(0xFFFFF, true, 0).to_option(@wire.OPT_BLOCK1)),
    "fffff8",
  )
}

///|
fn hex_of(opt : @wire.CoapOption) -> String {
  @wire.hex_encode(opt.value())
}

///|
test "BERT is rejected" {
  let msg = @wire.Message::new(@wire.Con, @wire.Code::put(), 1, b"").add_option(
    @wire.CoapOption::new(@wire.OPT_BLOCK1, b"\x0f"),
  )
  match Block::from_message(msg, @wire.OPT_BLOCK1) {
    Ok(_) => abort("SZX 7 must be rejected")
    Err(BertNotSupported) => ()
    Err(other) => abort("unexpected error: \{other}")
  }
}

///|
test "block1 upload of 600 bytes in 256 byte blocks completes" {
  let body = repeat_byte(b'a', 600)
  let assembler = Block1Assembler::new(4, 4096)
  let first = Block::new(0, true, 4)
  let status = assembler.push(first, @wire.slice_bytes(body, 0, 256)).unwrap()
  match status {
    Complete(_) => abort("upload finished too early")
    AwaitingMore => ()
  }
  assert_eq(assembler.received(), 256)
  assert_eq(assembler.expected_num(), 1)
  let second = assembler
    .push(Block::new(1, true, 4), @wire.slice_bytes(body, 256, 512))
    .unwrap()
  match second {
    Complete(_) => abort("upload finished too early")
    AwaitingMore => ()
  }
  let third = assembler
    .push(Block::new(2, false, 4), @wire.slice_bytes(body, 512, 600))
    .unwrap()
  match third {
    Complete(reassembled) => {
      assert_eq(reassembled.length().to_int(), 600)
      assert_eq(@wire.hex_encode(reassembled), @wire.hex_encode(body))
    }
    AwaitingMore => abort("last block must complete the body")
  }
}

///|
test "out of order block is reported with the expected number" {
  let assembler = Block1Assembler::new(4, 4096)
  let _ = assembler
    .push(Block::new(0, true, 4), repeat_byte(b'x', 256))
    .unwrap()
  match assembler.push(Block::new(2, false, 4), repeat_byte(b'x', 10)) {
    Ok(_) => abort("skipped block must be rejected")
    Err(UnexpectedBlock(expected, got)) => {
      assert_eq(expected, 1)
      assert_eq(got, 2)
    }
    Err(other) => abort("unexpected error: \{other}")
  }
}

///|
test "client may shrink the block size mid transfer" {
  let body = repeat_byte(b'z', 640)
  let assembler = Block1Assembler::new(5, 4096)
  let _ = assembler
    .push(Block::new(0, true, 5), @wire.slice_bytes(body, 0, 512))
    .unwrap()
  // Peer renegotiates down to 128 byte blocks and continues at byte 512.
  assert_eq(assembler.received(), 512)
  let status = assembler
    .push(Block::new(4, false, 3), @wire.slice_bytes(body, 512, 640))
    .unwrap()
  match status {
    Complete(done) => assert_eq(done.length().to_int(), 640)
    AwaitingMore => abort("expected completion after renegotiated final block")
  }
}

///|
test "payload larger than the declared block size is rejected" {
  let assembler = Block1Assembler::new(2, 4096)
  match assembler.push(Block::new(0, false, 2), repeat_byte(b'q', 65)) {
    Ok(_) => abort("oversized payload must be rejected")
    Err(PayloadTooLarge(got, allowed)) => {
      assert_eq(got, 65)
      assert_eq(allowed, 64)
    }
    Err(other) => abort("unexpected error: \{other}")
  }
}

///|
test "assembler enforces the total body limit" {
  let assembler = Block1Assembler::new(4, 300)
  let _ = assembler
    .push(Block::new(0, true, 4), repeat_byte(b'k', 256))
    .unwrap()
  match assembler.push(Block::new(1, false, 4), repeat_byte(b'k', 100)) {
    Ok(_) => abort("body limit must be enforced")
    Err(PayloadTooLarge(got, allowed)) => {
      assert_eq(got, 356)
      assert_eq(allowed, 300)
    }
    Err(other) => abort("unexpected error: \{other}")
  }
}

///|
test "block2 slicing sets the more flag correctly" {
  let body = body_of("The quick brown fox jumps over the lazy dog")
  let total = body.length().to_int()
  let first = slice_for_block2(body, Block::new(0, false, 0))
  assert_eq(first.block().more(), total > 16)
  assert_eq(
    @wire.hex_encode(first.payload()),
    @wire.hex_encode(@wire.slice_bytes(body, 0, 16)),
  )
  let last_num = total / 16
  let last = slice_for_block2(body, Block::new(last_num, false, 0))
  assert_eq(last.block().more(), false)
  assert_eq(first.payload().length().to_int(), 16)
  assert_eq(last.payload().length().to_int(), total - last_num * 16)
}

///|
test "block2 out of range detection" {
  let body = body_of("0123456789abcdef!")
  assert_true(!block2_out_of_range(body, Block::new(0, false, 0)))
  assert_true(!block2_out_of_range(body, Block::new(1, false, 0)))
  assert_true(block2_out_of_range(body, Block::new(2, false, 0)))
}

///|
test "block count helper" {
  assert_eq(block_count(0, 4), 0)
  assert_eq(block_count(1, 4), 1)
  assert_eq(block_count(256, 4), 1)
  assert_eq(block_count(257, 4), 2)
}
