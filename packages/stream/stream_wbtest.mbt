///|
fn payload_of(n : Int32) -> Bytes {
  let out : Array[Byte] = []
  for i in 0..<n {
    out.push(@wire.int_byte(i % 251))
  }
  Bytes::from_array(out)
}

///|
test "the RFC 8323 figure 5 example encodes to three bytes" {
  let msg = @wire.Message::new(@wire.Non, @wire.Code::valid(), 0, b"\x7f")
  assert_eq(@wire.hex_encode(frame(msg)), "01437f")
}

///|
test "options and payload are counted in the length field" {
  let msg = @wire.Message::new(@wire.Non, @wire.Code::get(), 0, b"").set_uri_path(
    "/a",
  )
  // Len = 2 (option header + 1 byte value), TKL = 0, code 0.01
  assert_eq(@wire.hex_encode(frame(msg)), "2001b161")
}

///|
test "payloads above 12 bytes use the 8 bit extended length" {
  let msg = @wire.Message::new(@wire.Non, @wire.Code::content(), 0, b"").with_payload(
    payload_of(200),
  )
  let wire = frame(msg)
  // options+payload = 1 marker + 200 bytes = 201, so Len = 13 and ext = 188.
  assert_eq(@wire.byte_int(wire[0]), 0xD0)
  assert_eq(@wire.byte_int(wire[1]), 188)
  assert_eq(@wire.byte_int(wire[2]), 0x45)
  assert_eq(@wire.byte_int(wire[3]), 0xFF)
  assert_eq(wire.length().to_int(), 204)
}

///|
test "payloads above 268 bytes use the 16 bit extended length" {
  let msg = @wire.Message::new(@wire.Non, @wire.Code::content(), 0, b"").with_payload(
    payload_of(300),
  )
  let wire = frame(msg)
  assert_eq(@wire.byte_int(wire[0]), 0xE0)
  assert_eq(@wire.byte_int(wire[1]), 0)
  assert_eq(@wire.byte_int(wire[2]), 32)
  assert_eq(@wire.byte_int(wire[3]), 0x45)
}

///|
test "a frame split across chunks decodes only when complete" {
  let original = @wire.Message::new(
      @wire.Non,
      @wire.Code::post(),
      0,
      b"\xde\xad",
    )
    .set_uri_path("/upload")
    .with_payload_text("hello")
  let wire = frame(original)
  let decoder = Decoder::new()
  let cut1 = 2
  let cut2 = wire.length().to_int() - 1
  let part1 = match decoder.push(@wire.slice_bytes(wire, 0, cut1)) {
    Ok(list) => list
    Err(err) => abort("decode failed: \{err}")
  }
  assert_eq(part1.length().to_int(), 0)
  assert_eq(decoder.buffered(), cut1)
  let part2 = match decoder.push(@wire.slice_bytes(wire, cut1, cut2)) {
    Ok(list) => list
    Err(err) => abort("decode failed: \{err}")
  }
  assert_eq(part2.length().to_int(), 0)
  let part3 = match
    decoder.push(@wire.slice_bytes(wire, cut2, wire.length().to_int())) {
    Ok(list) => list
    Err(err) => abort("decode failed: \{err}")
  }
  assert_eq(part3.length().to_int(), 1)
  assert_eq(decoder.buffered(), 0)
  let decoded = part3[0]
  assert_eq(decoded.code().bits(), @wire.Code::post().bits())
  assert_eq(@wire.hex_encode(decoded.token()), "dead")
  assert_eq(decoded.uri_path(), "/upload")
  assert_eq(@wire.bytes_text(decoded.payload()), "hello")
}

///|
test "several frames in one chunk are all decoded in order" {
  let decoder = Decoder::new()
  let a = frame(
    @wire.Message::new(@wire.Non, @wire.Code::get(), 0, b"\x01").set_uri_path(
      "/a",
    ),
  )
  let b = frame(
    @wire.Message::new(@wire.Non, @wire.Code::get(), 0, b"\x02").set_uri_path(
      "/b",
    ),
  )
  let joined = @wire.concat_bytes(a, b)
  let list = match decoder.push(joined) {
    Ok(list) => list
    Err(err) => abort("decode failed: \{err}")
  }
  assert_eq(list.length().to_int(), 2)
  assert_eq(list[0].uri_path(), "/a")
  assert_eq(list[1].uri_path(), "/b")
}

///|
test "CSM announces message size and block wise support" {
  let msg = csm(1152, true)
  let wire = frame(msg)
  let decoder = Decoder::new()
  let list = match decoder.push(wire) {
    Ok(list) => list
    Err(err) => abort("decode failed: \{err}")
  }
  let connection = Connection::new()
  assert_true(!connection.csm_received())
  match connection.on_message(list[0]) {
    PeerCsm(size, block_wise) => {
      assert_eq(size, 1152)
      assert_eq(block_wise, true)
    }
    _ => abort("expected a CSM event")
  }
  assert_true(connection.csm_received())
  assert_eq(connection.remote_max_size(), 1152)
}

///|
test "ping is answered with a pong carrying the same token" {
  let request = ping(b"\x2a\x2a")
  let response = pong(request.token(), true)
  assert_eq(@wire.hex_encode(response.token()), "2a2a")
  assert_true(response.has_option(2))
  let connection = Connection::new()
  match connection.on_message(request) {
    Ping(token) => assert_eq(@wire.hex_encode(token), "2a2a")
    _ => abort("expected a ping")
  }
  match connection.on_message(response) {
    Pong(token) => assert_eq(@wire.hex_encode(token), "2a2a")
    _ => abort("expected a pong")
  }
}

///|
test "abort carries its diagnostic payload" {
  let msg = abort_message("bad CSM option")
  let decoder = Decoder::new()
  let list = match decoder.push(frame(msg)) {
    Ok(list) => list
    Err(err) => abort("decode failed: \{err}")
  }
  let connection = Connection::new()
  match connection.on_message(list[0]) {
    Abort(text) => assert_eq(text, "bad CSM option")
    _ => abort("expected an abort")
  }
}

///|
test "requests and responses are classified by code class" {
  let connection = Connection::new()
  match
    connection.on_message(
      @wire.Message::new(@wire.Non, @wire.Code::get(), 0, b""),
    ) {
    Request(_) => ()
    _ => abort("0.01 is a request")
  }
  match
    connection.on_message(
      @wire.Message::new(@wire.Non, @wire.Code::content(), 0, b""),
    ) {
    Response(_) => ()
    _ => abort("2.05 is a response")
  }
}
