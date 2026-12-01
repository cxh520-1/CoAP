///|
fn blob(n : Int32) -> Bytes {
  let out : Array[Byte] = []
  for i in 0..<n {
    out.push(@wire.int_byte(i % 251))
  }
  Bytes::from_array(out)
}

///|
fn demo_server() -> Server {
  let server = Server::new()
  server.add(
    Resource::new("/sensors/temp", fn(_req) { Response::text("21.5 C") })
    .with_title("Temperature")
    .with_type("temperature-c")
    .with_observable(true),
  )
  server.add(
    Resource::new("/upload", fn(req) {
      Response::text("received \{req.payload().length().to_int()} bytes")
    })
    .with_title("Upload target")
    .with_type("text"),
  )
  server.add(
    Resource::new("/blob", fn(_req) {
      Response::content(@wire.CT_OCTET_STREAM, blob(2500))
    }).with_title("Large representation"),
  )
  server
}

///|
fn get_request(path : String) -> @wire.Message {
  @wire.Message::new(@wire.Con, @wire.Code::get(), 0x1001, b"\x11\x22").set_uri_path(
    path,
  )
}

///|
test "GET on a resource returns 2.05 reusing the request token" {
  let server = demo_server()
  let reply = server.handle("peer:1", get_request("/sensors/temp")).unwrap()
  assert_eq(reply.typ(), @wire.Ack)
  assert_eq(reply.message_id(), 0x1001)
  assert_eq(@wire.hex_encode(reply.token()), "1122")
  assert_eq(reply.code().to_dotted(), "2.05")
  assert_eq(reply.content_format(), Some(@wire.CT_TEXT_PLAIN))
  assert_eq(@utf8.decode_lossy(reply.payload()[:]), "21.5 C")
}

///|
test "unknown path yields 4.04 with a diagnostic body" {
  let server = demo_server()
  let reply = server.handle("peer:1", get_request("/nope")).unwrap()
  assert_eq(reply.code().to_dotted(), "4.04")
  assert_true(@utf8.decode_lossy(reply.payload()[:]).contains("no resource"))
}

///|
test "unknown critical option is rejected with 4.02" {
  let server = demo_server()
  let request = get_request("/sensors/temp").add_option(
    @wire.CoapOption::uint(1001, 1),
  )
  let reply = server.handle("peer:1", request).unwrap()
  assert_eq(reply.code().to_dotted(), "4.02")
}

///|
test "elective unknown options are ignored" {
  let server = demo_server()
  let request = get_request("/sensors/temp").add_option(
    @wire.CoapOption::uint(1000, 1),
  )
  let reply = server.handle("peer:1", request).unwrap()
  assert_eq(reply.code().to_dotted(), "2.05")
}

///|
test "discovery lists resources with their attributes" {
  let server = demo_server()
  let reply = server.handle("peer:1", get_request("/.well-known/core")).unwrap()
  assert_eq(reply.code().to_dotted(), "2.05")
  assert_eq(reply.content_format(), Some(@wire.CT_LINK_FORMAT))
  let body = @utf8.decode_lossy(reply.payload()[:])
  assert_true(body.contains("</sensors/temp>;rt=\"temperature-c\""))
  assert_true(body.contains(";obs"))
  assert_true(body.contains("</upload>"))
  assert_true(body.contains(";obs"))
  assert_true(body.contains("</upload>"))
}

///|
test "NON requests are answered with NON and the same message id" {
  let server = demo_server()
  let request = @wire.Message::new(
    @wire.Non,
    @wire.Code::get(),
    0x2002,
    b"\x01",
  ).set_uri_path("/sensors/temp")
  let reply = server.handle("peer:1", request).unwrap()
  assert_eq(reply.typ(), @wire.Non)
  assert_eq(reply.message_id(), 0x2002)
}

///|
test "acknowledgements of responses are not answered" {
  let server = demo_server()
  let ack = @wire.Message::new(
    @wire.Ack,
    @wire.Code::empty_message(),
    0x3003,
    b"",
  )
  assert_true(server.handle("peer:1", ack) is None)
}

///|
test "block1 upload is acknowledged and then reassembled" {
  let server = demo_server()
  let body = blob(600)
  // First chunk: 256 bytes, more = true.
  let first = @wire.Message::new(@wire.Con, @wire.Code::put(), 0x4001, b"\x33")
    .set_uri_path("/upload")
    .add_option(@blockwise.Block::new(0, true, 4).to_option(@wire.OPT_BLOCK1))
    .with_payload(@wire.slice_bytes(body, 0, 256))
  let reply1 = server.handle("peer:1", first).unwrap()
  assert_eq(reply1.code().to_dotted(), "2.31")
  let echo = @blockwise.Block::from_message(reply1, @wire.OPT_BLOCK1)
    .unwrap()
    .unwrap()
  assert_eq(echo.num(), 0)
  assert_eq(echo.more(), false)
  // Second chunk.
  let second = @wire.Message::new(@wire.Con, @wire.Code::put(), 0x4002, b"\x33")
    .set_uri_path("/upload")
    .add_option(@blockwise.Block::new(1, true, 4).to_option(@wire.OPT_BLOCK1))
    .with_payload(@wire.slice_bytes(body, 256, 512))
  let reply2 = server.handle("peer:1", second).unwrap()
  assert_eq(reply2.code().to_dotted(), "2.31")
  // Final chunk completes the representation.
  let third = @wire.Message::new(@wire.Con, @wire.Code::put(), 0x4003, b"\x33")
    .set_uri_path("/upload")
    .add_option(@blockwise.Block::new(2, false, 4).to_option(@wire.OPT_BLOCK1))
    .with_payload(@wire.slice_bytes(body, 512, 600))
  let reply3 = server.handle("peer:1", third).unwrap()
  assert_eq(reply3.code().to_dotted(), "2.05")
  assert_eq(@utf8.decode_lossy(reply3.payload()[:]), "received 600 bytes")
}

///|
test "block1 out of order is answered with 4.08 and the expected block" {
  let server = demo_server()
  let second = @wire.Message::new(@wire.Con, @wire.Code::put(), 0x4101, b"\x33")
    .set_uri_path("/upload")
    .add_option(@blockwise.Block::new(1, true, 4).to_option(@wire.OPT_BLOCK1))
    .with_payload(blob(256))
  let reply = server.handle("peer:1", second).unwrap()
  assert_eq(reply.code().to_dotted(), "4.08")
  let echo = @blockwise.Block::from_message(reply, @wire.OPT_BLOCK1)
    .unwrap()
    .unwrap()
  assert_eq(echo.num(), 0)
}

///|
test "block2 slices a large representation and the pieces reassemble" {
  let server = demo_server()
  let expected = blob(2500)
  let collected : Array[Byte] = []
  let mut num = 0
  let mut more = true
  while more {
    let request = get_request("/blob").add_option(
      @blockwise.Block::new(num, false, 6).to_option(@wire.OPT_BLOCK2),
    )
    let reply = server.handle("peer:1", request).unwrap()
    assert_eq(reply.code().to_dotted(), "2.05")
    let block = @blockwise.Block::from_message(reply, @wire.OPT_BLOCK2)
      .unwrap()
      .unwrap()
    assert_eq(block.num(), num)
    more = block.more()
    for i in 0..<reply.payload().length().to_int() {
      collected.push(reply.payload()[i])
    }
    num = num + 1
  }
  assert_eq(num, 3)
  assert_eq(collected.length().to_int(), 2500)
  let rebuilt = Bytes::from_array(collected)
  assert_eq(@wire.hex_encode(rebuilt), @wire.hex_encode(expected))
}

///|
test "a large representation is sliced even when the client sends no block2" {
  let server = demo_server()
  let reply = server.handle("peer:1", get_request("/blob")).unwrap()
  let block = @blockwise.Block::from_message(reply, @wire.OPT_BLOCK2)
    .unwrap()
    .unwrap()
  assert_eq(block.num(), 0)
  assert_eq(block.more(), true)
  assert_eq(reply.payload().length().to_int(), 1024)
  assert_eq(reply.uint_option(@wire.OPT_SIZE2), Some(2500))
}

///|
test "block2 past the end is a 4.02" {
  let server = demo_server()
  let request = get_request("/blob").add_option(
    @blockwise.Block::new(9, false, 6).to_option(@wire.OPT_BLOCK2),
  )
  let reply = server.handle("peer:1", request).unwrap()
  assert_eq(reply.code().to_dotted(), "4.02")
}

///|
test "observe registration, notification and deregistration" {
  let server = demo_server()
  let register = get_request("/sensors/temp").add_option(
    @wire.CoapOption::uint(@wire.OPT_OBSERVE, 0),
  )
  let reply = server.handle("peer:1", register).unwrap()
  assert_eq(reply.code().to_dotted(), "2.05")
  assert_eq(reply.uint_option(@wire.OPT_OBSERVE), Some(0))
  assert_eq(server.observer_count("/sensors/temp"), 1)
  // Two changes produce two notifications with increasing sequence numbers.
  let mut counter = 0
  let first = server.notifications(
    "/sensors/temp",
    @wire.Code::content(),
    @utf8.encode("22.0 C"),
    100,
    fn() {
      counter = counter + 1
      0x5000 + counter
    },
  )
  assert_eq(first.length().to_int(), 1)
  assert_eq(first[0].typ(), @wire.Non)
  assert_eq(@wire.hex_encode(first[0].token()), "1122")
  assert_eq(first[0].uint_option(@wire.OPT_OBSERVE), Some(1))
  let second = server.notifications(
    "/sensors/temp",
    @wire.Code::content(),
    @utf8.encode("22.5 C"),
    200,
    fn() {
      counter = counter + 1
      0x5000 + counter
    },
  )
  assert_eq(second[0].uint_option(@wire.OPT_OBSERVE), Some(2))
  assert_eq(@utf8.decode_lossy(second[0].payload()[:]), "22.5 C")
  // Deregistration stops the notifications.
  let deregister = get_request("/sensors/temp").add_option(
    @wire.CoapOption::uint(@wire.OPT_OBSERVE, 1),
  )
  let _ = server.handle("peer:1", deregister).unwrap()
  assert_eq(server.observer_count("/sensors/temp"), 0)
  let after = server.notifications(
    "/sensors/temp",
    @wire.Code::content(),
    @utf8.encode("23.0 C"),
    300,
    fn() { 0x6000 },
  )
  assert_eq(after.length().to_int(), 0)
}

///|
test "wire roundtrip through the server preserves the request identity" {
  let server = demo_server()
  let request = get_request("/sensors/temp")
  let wire = request.encode().unwrap()
  let reply = server.handle_wire("peer:1", wire).unwrap().unwrap()
  let decoded = @wire.Message::decode(reply).unwrap()
  assert_eq(decoded.code().to_dotted(), "2.05")
  assert_eq(decoded.message_id(), 0x1001)
  assert_eq(@wire.hex_encode(decoded.token()), "1122")
}
