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
    .with_type("text")
    .with_methods(METHOD_GET | METHOD_PUT),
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

///|
test "a retransmitted CON is answered from the cache and runs the handler once" {
  let server = Server::new()
  let mut calls = 0
  server.add(
    Resource::new("/counter", fn(_req) {
      calls = calls + 1
      Response::text("call \{calls}")
    }).with_methods(METHOD_GET | METHOD_PUT),
  )
  let request = @wire.Message::new(
      @wire.Con,
      @wire.Code::put(),
      0x7001,
      b"\x77",
    )
    .set_uri_path("/counter")
    .with_payload(@utf8.encode("a"))
  let first = server.handle("peer:9", request).unwrap()
  // The same datagram again: RFC 7252 section 4.5 wants the same answer and no
  // second execution of the handler.
  let second = server.handle("peer:9", request).unwrap()
  assert_eq(calls, 1)
  assert_eq(
    @wire.hex_encode(first.encode().unwrap()),
    @wire.hex_encode(second.encode().unwrap()),
  )
  // A different message id is a new exchange, even with the same bytes.
  let fresh = request.with_message_id(0x7002)
  let _ = server.handle("peer:9", fresh).unwrap()
  assert_eq(calls, 2)
}

///|
test "a GET carries a four byte ETag derived from the representation" {
  let server = demo_server()
  let reply = server.handle("peer:1", get_request("/sensors/temp")).unwrap()
  let tag = reply.option(@wire.OPT_ETAG).unwrap()
  assert_eq(tag.value().length().to_int(), 4)
  // SHA-256("21.5 C") truncated to four bytes, kept as a regression vector.
  assert_eq(
    @wire.hex_encode(tag.value()),
    @wire.hex_encode(b"\x58\x87\xCF\x3F"),
  )
}

///|
test "a GET whose ETag matches is answered 2.03 Valid without a payload" {
  let server = demo_server()
  let request = get_request("/sensors/temp").add_option(
    @wire.CoapOption::new(@wire.OPT_ETAG, b"\x58\x87\xCF\x3F"),
  )
  let reply = server.handle("peer:1", request).unwrap()
  assert_eq(reply.code().to_dotted(), "2.03")
  assert_eq(reply.payload().length().to_int(), 0)
  assert_eq(
    @wire.hex_encode(reply.option(@wire.OPT_ETAG).unwrap().value()),
    @wire.hex_encode(b"\x58\x87\xCF\x3F"),
  )
}

///|
test "a stale ETag still gets the full representation" {
  let server = demo_server()
  let request = get_request("/sensors/temp").add_option(
    @wire.CoapOption::new(@wire.OPT_ETAG, b"\x00\x00\x00\x00"),
  )
  let reply = server.handle("peer:1", request).unwrap()
  assert_eq(reply.code().to_dotted(), "2.05")
  assert_eq(@utf8.decode_lossy(reply.payload()[:]), "21.5 C")
}

///|
test "If-Match with a stale tag is a 4.12 and the handler never runs" {
  let server = Server::new()
  let mut writes = 0
  server.add(
    Resource::new("/config", fn(req) {
      // Only writes are counted: the precondition probe is a GET.
      if req.code().bits() == @wire.Code::put().bits() {
        writes = writes + 1
      }
      Response::text("ok")
    }).with_methods(METHOD_GET | METHOD_PUT),
  )
  let stale = @wire.Message::new(@wire.Con, @wire.Code::put(), 0x7201, b"\x21")
    .set_uri_path("/config")
    .add_option(@wire.CoapOption::new(@wire.OPT_IF_MATCH, b"\x00\x00\x00\x00"))
    .with_payload(@utf8.encode("v2"))
  let rejected = server.handle("peer:1", stale).unwrap()
  assert_eq(rejected.code().to_dotted(), "4.12")
  assert_eq(writes, 0)
  // The matching tag, taken from a GET, lets the write through.
  let get = server.handle("peer:1", get_request("/config")).unwrap()
  let tag = get.option(@wire.OPT_ETAG).unwrap().value()
  let accepted = @wire.Message::new(
      @wire.Con,
      @wire.Code::put(),
      0x7202,
      b"\x22",
    )
    .set_uri_path("/config")
    .add_option(@wire.CoapOption::new(@wire.OPT_IF_MATCH, tag))
    .with_payload(@utf8.encode("v2"))
  let reply = server.handle("peer:1", accepted).unwrap()
  assert_eq(reply.code().to_dotted(), "2.05")
  assert_eq(writes, 1)
}

///|
test "If-None-Match fails because the resource tree is static" {
  let server = demo_server()
  let request = @wire.Message::new(
      @wire.Con,
      @wire.Code::put(),
      0x7301,
      b"\x23",
    )
    .set_uri_path("/upload")
    .add_option(@wire.CoapOption::flag(@wire.OPT_IF_NONE_MATCH))
    .with_payload(@utf8.encode("x"))
  let reply = server.handle("peer:1", request).unwrap()
  assert_eq(reply.code().to_dotted(), "4.12")
  assert_true(@utf8.decode_lossy(reply.payload()[:]).contains("already exists"))
}

///|
test "a Size1 above the limit is a 4.13 with the accepted size" {
  let server = demo_server().with_max_body(1024)
  let request = @wire.Message::new(
      @wire.Con,
      @wire.Code::put(),
      0x8101,
      b"\x55",
    )
    .set_uri_path("/upload")
    .add_option(@wire.CoapOption::uint(@wire.OPT_SIZE1, 4096))
    .with_payload(blob(256))
  let reply = server.handle("peer:1", request).unwrap()
  assert_eq(reply.code().to_dotted(), "4.13")
  assert_eq(reply.uint_option(@wire.OPT_SIZE1), Some(1024))
}

///|
test "a reset cancels the subscription that owns the token" {
  let server = demo_server()
  let register = get_request("/sensors/temp").add_option(
    @wire.CoapOption::uint(@wire.OPT_OBSERVE, 0),
  )
  let _ = server.handle("peer:1", register).unwrap()
  assert_eq(server.observer_count("/sensors/temp"), 1)
  // RFC 7641 section 3.6: the Reset echoes the token of the notification.
  let rst = @wire.Message::new(
    @wire.Rst,
    @wire.Code::empty_message(),
    0x9001,
    b"\x11\x22",
  )
  assert_true(server.handle("peer:1", rst) is None)
  assert_eq(server.observer_count("/sensors/temp"), 0)
}

///|
test "discovery filters on rt, href prefix and ct, and ignores unknown keys" {
  let server = Server::new()
  server.add(
    Resource::new("/sensors/temp", fn(_r) { Response::text("21.5 C") })
    .with_type("temperature-c")
    .with_content_format(@wire.CT_TEXT_PLAIN),
  )
  server.add(
    Resource::new("/sensors/rh", fn(_r) { Response::text("40 %") })
    .with_type("humidity")
    .with_content_format(@wire.CT_TEXT_PLAIN),
  )
  server.add(
    Resource::new("/actuator/led", fn(_r) { Response::text("off") })
    .with_type("light")
    .with_content_format(@wire.CT_JSON),
  )
  let temp_only = server
    .handle(
      "peer:1",
      get_request("/.well-known/core").set_uri_query("rt=temperature-c"),
    )
    .unwrap()
  let body = @utf8.decode_lossy(temp_only.payload()[:])
  assert_true(body.contains("</sensors/temp>"))
  assert_true(!body.contains("</sensors/rh>"))
  // `href` is a prefix match and the trailing star is what makes it one.
  let sensors = server
    .handle(
      "peer:1",
      get_request("/.well-known/core").set_uri_query("href=/sensors*"),
    )
    .unwrap()
  let prefix_body = @utf8.decode_lossy(sensors.payload()[:])
  assert_true(prefix_body.contains("</sensors/temp>"))
  assert_true(prefix_body.contains("</sensors/rh>"))
  assert_true(!prefix_body.contains("</actuator/led>"))
  let json = server
    .handle("peer:1", get_request("/.well-known/core").set_uri_query("ct=50"))
    .unwrap()
  let json_body = @utf8.decode_lossy(json.payload()[:])
  assert_true(json_body.contains("</actuator/led>"))
  assert_true(!json_body.contains("</sensors/temp>"))
  // An attribute this server does not know narrows nothing.
  let unknown = server
    .handle("peer:1", get_request("/.well-known/core").set_uri_query("foo=bar"))
    .unwrap()
  let unknown_body = @utf8.decode_lossy(unknown.payload()[:])
  assert_true(unknown_body.contains("</sensors/temp>"))
  assert_true(unknown_body.contains("</actuator/led>"))
}

///|
test "link format advertises the declared content format" {
  let server = Server::new()
  server.add(
    Resource::new("/sensors/temp", fn(_r) { Response::text("21.5 C") })
    .with_type("temperature-c")
    .with_content_format(@wire.CT_TEXT_PLAIN),
  )
  let reply = server.handle("peer:1", get_request("/.well-known/core")).unwrap()
  let body = @utf8.decode_lossy(reply.payload()[:])
  assert_eq(body, "</sensors/temp>;rt=\"temperature-c\";ct=0")
}

///|
test "the exchange quoted in the proposal is the exchange the code produces" {
  let server = demo_server()
  let request = @wire.Message::new(
    @wire.Con,
    @wire.Code::get(),
    0x0007,
    b"\x00\x00\x00\x07",
  ).set_uri_path("/sensors/temp")
  assert_eq(
    @wire.hex_encode(request.encode().unwrap()),
    "4401000700000007b773656e736f72730474656d70",
  )
  let reply = server.handle("peer:1", request).unwrap()
  // ETag (4 bytes, SHA-256 truncated), Content-Format 0, then the payload.
  assert_eq(
    @wire.hex_encode(reply.encode().unwrap()),
    "6445000700000007445887cf3f80ff32312e352043",
  )
}

///|
test "a notification carries the content format the resource declared" {
  let server = Server::new()
  server.add(
    Resource::new("/sensors/temp", fn(_r) { Response::text("21.5 C") })
    .with_type("temperature-c")
    .with_content_format(@wire.CT_TEXT_PLAIN)
    .with_observable(true),
  )
  let register = get_request("/sensors/temp").add_option(
    @wire.CoapOption::uint(@wire.OPT_OBSERVE, 0),
  )
  let _ = server.handle("peer:1", register).unwrap()
  let notes = server.notifications(
    "/sensors/temp",
    @wire.Code::content(),
    @utf8.encode("22.5 C"),
    10,
    fn() { 0x7001 },
  )
  assert_eq(notes.length().to_int(), 1)
  assert_eq(notes[0].content_format(), Some(@wire.CT_TEXT_PLAIN))
  assert_eq(notes[0].uint_option(@wire.OPT_OBSERVE), Some(1))
  assert_eq(@utf8.decode_lossy(notes[0].payload()[:]), "22.5 C")
}

///|
test "the discovery document can be validated with its own ETag" {
  let server = demo_server()
  let first = server.handle("peer:1", get_request("/.well-known/core")).unwrap()
  let tag = first.option(@wire.OPT_ETAG).unwrap()
  let second = server
    .handle(
      "peer:1",
      get_request("/.well-known/core")
      .with_message_id(0x1002)
      .add_option(@wire.CoapOption::new(@wire.OPT_ETAG, tag.value())),
    )
    .unwrap()
  assert_eq(second.code().to_dotted(), "2.03")
  assert_eq(second.payload().length().to_int(), 0)
}

///|
test "a method the resource does not implement is 4.05 and the handler never runs" {
  let server = Server::new()
  let mut calls = 0
  server.add(
    Resource::new("/sensors/temp", fn(_req) {
      calls = calls + 1
      Response::text("21.5 C")
    }),
  )
  // DELETE is not in the default method set (GET only).
  let delete = @wire.Message::new(
    @wire.Con,
    @wire.Code::delete(),
    0x5001,
    b"\x01",
  ).set_uri_path("/sensors/temp")
  let reply = server.handle("peer:1", delete).unwrap()
  assert_eq(reply.code().to_dotted(), "4.05")
  assert_eq(calls, 0)
  // POST is not implemented either, even with a body attached.
  let post = @wire.Message::new(@wire.Con, @wire.Code::post(), 0x5002, b"\x02")
    .set_uri_path("/sensors/temp")
    .with_payload(@utf8.encode("x"))
  assert_eq(server.handle("peer:1", post).unwrap().code().to_dotted(), "4.05")
  assert_eq(calls, 0)
  // GET still works, so the rejection was about the method and nothing else.
  let get = server.handle("peer:1", get_request("/sensors/temp")).unwrap()
  assert_eq(get.code().to_dotted(), "2.05")
  assert_eq(calls, 1)
  // Declaring PUT makes the same resource accept a write.
  server.add(
    Resource::new("/sensors/temp", fn(_req) {
      Response::new(@wire.Code::changed())
    }).with_methods(METHOD_PUT),
  )
  let put = @wire.Message::new(@wire.Con, @wire.Code::put(), 0x5003, b"\x03")
    .set_uri_path("/sensors/temp")
    .with_payload(@utf8.encode("v2"))
  assert_eq(server.handle("peer:1", put).unwrap().code().to_dotted(), "2.04")
}

///|
test "accept: a format the resource does not offer is 4.06" {
  let server = Server::new()
  server.add(
    Resource::new("/cfg", fn(_req) { Response::text("a=1") }).with_content_format(
      @wire.CT_TEXT_PLAIN,
    ),
  )
  let base = @wire.Message::new(@wire.Con, @wire.Code::get(), 0x6001, b"\x01").set_uri_path(
    "/cfg",
  )
  let wants_cbor = base.add_option(
    @wire.CoapOption::uint(@wire.OPT_ACCEPT, @wire.CT_CBOR),
  )
  assert_eq(
    server.handle("peer:1", wants_cbor).unwrap().code().to_dotted(),
    "4.06",
  )
  let wants_text = base.add_option(
    @wire.CoapOption::uint(@wire.OPT_ACCEPT, @wire.CT_TEXT_PLAIN),
  )
  assert_eq(
    server.handle("peer:1", wants_text).unwrap().code().to_dotted(),
    "2.05",
  )
  // No Accept at all means no preference, so the representation is served.
  assert_eq(server.handle("peer:1", base).unwrap().code().to_dotted(), "2.05")
}

///|
test "no-response: a suppressed class is dropped, the rest still answers" {
  let server = Server::new()
  server.add(Resource::new("/t", fn(_req) { Response::text("v") }))
  // NON request that suppresses 2.xx: nothing goes back at all.
  let silent = @wire.Message::new(@wire.Non, @wire.Code::get(), 0x6101, b"\x02")
    .set_uri_path("/t")
    .add_option(@wire.CoapOption::uint(@wire.OPT_NO_RESPONSE, 2))
  assert_true(server.handle("peer:1", silent) is None)
  // The same suppression on a CON request still has to stop retransmission,
  // so an empty ACK goes back.
  let confirmed = @wire.Message::new(
      @wire.Con,
      @wire.Code::get(),
      0x6102,
      b"\x02",
    )
    .set_uri_path("/t")
    .add_option(@wire.CoapOption::uint(@wire.OPT_NO_RESPONSE, 2))
  let ack = server.handle("peer:1", confirmed).unwrap()
  assert_eq(ack.typ(), @wire.Ack)
  assert_eq(ack.code().to_dotted(), "0.00")
  assert_eq(@wire.hex_encode(ack.token()), "")
  assert_eq(ack.options().length().to_int(), 0)
  // Suppressing 4.xx does not suppress a successful response.
  let only_errors = @wire.Message::new(
      @wire.Non,
      @wire.Code::get(),
      0x6103,
      b"\x03",
    )
    .set_uri_path("/t")
    .add_option(@wire.CoapOption::uint(@wire.OPT_NO_RESPONSE, 8))
  let reply = server.handle("peer:1", only_errors).unwrap()
  assert_eq(reply.code().to_dotted(), "2.05")
  // And suppressing 4.xx does drop the 4.04.
  let missing = @wire.Message::new(
      @wire.Non,
      @wire.Code::get(),
      0x6104,
      b"\x04",
    )
    .set_uri_path("/nope")
    .add_option(@wire.CoapOption::uint(@wire.OPT_NO_RESPONSE, 8))
  assert_true(server.handle("peer:1", missing) is None)
}

///|
test "observe: a large notification carries one block, an ETag and Size2" {
  let server = Server::new()
  server.add(
    Resource::new("/big", fn(_req) {
      Response::content(@wire.CT_OCTET_STREAM, blob(2500))
    })
    .with_observable(true)
    .with_content_format(@wire.CT_OCTET_STREAM),
  )
  let register = get_request("/big").add_option(
    @wire.CoapOption::uint(@wire.OPT_OBSERVE, 0),
  )
  assert_eq(
    server.handle("peer:1", register).unwrap().code().to_dotted(),
    "2.05",
  )
  let mut counter = 0
  let notes = server.notifications(
    "/big",
    @wire.Code::content(),
    blob(2500),
    100,
    fn() {
      counter = counter + 1
      0x7000 + counter
    },
  )
  assert_eq(notes.length().to_int(), 1)
  let note = notes[0]
  assert_eq(note.typ(), @wire.Non)
  // RFC 7959 section 2.6: the notification is the first block only.
  assert_eq(note.payload().length().to_int(), 1024)
  let block = @blockwise.Block::from_message(note, @wire.OPT_BLOCK2)
    .unwrap()
    .unwrap()
  assert_eq(block.num(), 0)
  assert_true(block.more())
  assert_eq(block.szx(), 6)
  // The ETag is what lets the client prove all blocks belong together.
  assert_eq(
    @wire.hex_encode(note.option(@wire.OPT_ETAG).unwrap().value()),
    @wire.hex_encode(etag_of(blob(2500))),
  )
  assert_eq(note.uint_option(@wire.OPT_SIZE2), Some(2500))
  // Fetching block 1 is an ordinary GET, without Observe, on a new token.
  let fetch = get_request("/big").add_option(
    @blockwise.Block::new(1, false, 6).to_option(@wire.OPT_BLOCK2),
  )
  let second = server.handle("peer:1", fetch).unwrap()
  assert_eq(second.payload().length().to_int(), 1024)
  assert_eq(
    @wire.hex_encode(second.payload()),
    @wire.hex_encode(@wire.slice_bytes(blob(2500), 1024, 2048)),
  )
  assert_false(second.has_option(@wire.OPT_OBSERVE))
}
