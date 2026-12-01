///|
fn must_decode(data : Bytes) -> Message {
  match Message::decode(data) {
    Ok(msg) => msg
    Err(err) => abort("unexpected decode error: \{err}")
  }
}

///|
fn must_encode(msg : Message) -> Bytes {
  match msg.encode() {
    Ok(data) => data
    Err(err) => abort("unexpected encode error: \{err}")
  }
}

///|
test "code splits into class and detail" {
  let created = Code::created()
  assert_eq(created.class_(), 2)
  assert_eq(created.detail(), 1)
  assert_eq(created.to_dotted(), "2.01")
  assert_eq(Code::continue_().to_dotted(), "2.31")
  assert_eq(Code::request_entity_too_large().to_dotted(), "4.13")
  assert_eq(Code::new(0x45).reason(), "2.05 Content")
  assert_eq(Code::from_parts(4, 4).bits(), 0x84)
}

///|
test "code classes are classified correctly" {
  assert_true(Code::get().is_request())
  assert_true(!Code::content().is_request())
  assert_true(Code::content().is_response())
  assert_true(Code::content().is_success())
  assert_true(Code::not_found().is_client_error())
  assert_true(Code::internal_server_error().is_server_error())
  assert_true(Code::csm().is_signaling())
  assert_true(Code::empty_message().is_empty())
}

///|
test "plain GET encodes to the canonical eight bytes" {
  let request = Message::new(Con, Code::get(), 0x7D34, b"\x01").set_uri_path(
    "/test",
  )
  let wire = must_encode(request)
  assert_eq(hex_encode(wire), "41017d3401b474657374")
}

///|
test "roundtrip keeps type, code, id, token, options and payload" {
  let original = Message::new(Non, Code::post(), 0x1234, b"\xde\xad\xbe\xef")
    .set_uri_path("/sensors/temp")
    .set_uri_query("unit=celsius&fresh=1")
    .add_option(CoapOption::uint(OPT_CONTENT_FORMAT, CT_JSON))
    .add_option(CoapOption::uint(OPT_ACCEPT, CT_CBOR))
    .with_payload_text("{\"v\":21.5}")
  let wire = must_encode(original)
  let decoded = must_decode(wire)
  assert_eq(decoded.typ(), Non)
  assert_eq(decoded.code().bits(), Code::post().bits())
  assert_eq(decoded.message_id(), 0x1234)
  assert_eq(hex_encode(decoded.token()), "deadbeef")
  assert_eq(decoded.uri_path(), "/sensors/temp")
  assert_eq(decoded.uri_query(), "unit=celsius&fresh=1")
  assert_eq(decoded.content_format(), Some(CT_JSON))
  assert_eq(decoded.uint_option(OPT_ACCEPT), Some(CT_CBOR))
  assert_eq(bytes_text(decoded.payload()), "{\"v\":21.5}")
}

///|
test "options are emitted in ascending order regardless of insertion order" {
  let msg = Message::new(Con, Code::get(), 1, b"")
    .add_option(CoapOption::uint(OPT_ACCEPT, CT_JSON))
    .add_option(CoapOption::text(OPT_URI_PATH, "b"))
    .add_option(CoapOption::uint(OPT_OBSERVE, 0))
    .add_option(CoapOption::text(OPT_URI_PATH, "a"))
  let wire = must_encode(msg)
  let decoded = must_decode(wire)
  let numbers : Array[Int32] = []
  for opt in decoded.options() {
    numbers.push(opt.number())
  }
  // Observe (6), Uri-Path (11) twice, Accept (17).
  assert_eq(numbers.length().to_int(), 4)
  assert_eq(numbers[0], OPT_OBSERVE)
  assert_eq(numbers[1], OPT_URI_PATH)
  assert_eq(numbers[2], OPT_URI_PATH)
  assert_eq(numbers[3], OPT_ACCEPT)
  // Repetition order inside one number is preserved: "b" came first.
  assert_eq(decoded.uri_path(), "/b/a")
}

///|
test "option delta and length extensions follow the 13/14 escape rules" {
  // Size1 (60) with value 1024: delta 60 -> nibble 13 + one byte (60-13=47),
  // length 2 -> nibble 2.  Head byte 0xD2.
  let msg = Message::new(Con, Code::put(), 7, b"").add_option(
    CoapOption::uint(OPT_SIZE1, 1024),
  )
  let wire = must_encode(msg)
  assert_eq(hex_encode(wire), "40030007d22f0400")
  // Option 258 (No-Response) needs the two byte extension: 258-269 is
  // negative, so this must be rejected by the encoder only if we force it;
  // instead check that 300 (a proxy option) uses nibble 14.
  let big = Message::new(Con, Code::get(), 8, b"").add_option(
    CoapOption::uint(300, 1),
  )
  let wire2 = must_encode(big)
  assert_eq(hex_encode(wire2), "40010008e1001f01")
  let back = must_decode(wire2)
  assert_eq(back.options()[0].number(), 300)
}

///|
test "a payload may contain the payload marker byte" {
  let payload = b"\xff\x00\xff\xff"
  let msg = Message::new(Con, Code::content(), 9, b"").with_payload(payload)
  let wire = must_encode(msg)
  let decoded = must_decode(wire)
  assert_eq(hex_encode(decoded.payload()), "ff00ffff")
}

///|
test "payload marker without payload is rejected" {
  let bytes = hex_decode("41017d3401b474657374ff").unwrap()
  let result = Message::decode(bytes)
  match result {
    Ok(_) => abort("payload marker with no payload must not decode")
    Err(EmptyPayload(off)) => assert_eq(off, 10)
    Err(other) => abort("unexpected error: \{other}")
  }
}

///|
test "reserved token lengths are rejected" {
  let bytes = hex_decode("49017d34").unwrap()
  match Message::decode(bytes) {
    Ok(_) => abort("token length 9 must not decode")
    Err(BadTokenLength(9)) => ()
    Err(other) => abort("unexpected error: \{other}")
  }
}

///|
test "wrong version is rejected" {
  let bytes = hex_decode("81017d3401b474657374").unwrap()
  match Message::decode(bytes) {
    Ok(_) => abort("version 2 must not decode")
    Err(BadVersion(2)) => ()
    Err(other) => abort("unexpected error: \{other}")
  }
}

///|
test "empty message must not carry a body" {
  let bytes = hex_decode("60007d340001").unwrap()
  match Message::decode(bytes) {
    Ok(_) => abort("empty message with token must not decode")
    Err(EmptyMessageWithBody) => ()
    Err(other) => abort("unexpected error: \{other}")
  }
}

///|
test "bare ACK of an empty message decodes to four bytes" {
  let decoded = must_decode(hex_decode("60007d34").unwrap())
  assert_eq(decoded.typ(), Ack)
  assert_true(decoded.code().is_empty())
  assert_eq(decoded.message_id(), 0x7D34)
  assert_eq(decoded.options().length().to_int(), 0)
}

///|
test "truncated option value is rejected" {
  // Uri-Path declares five bytes but only three follow.
  let bytes = hex_decode("41017d3401b57465").unwrap()
  match Message::decode(bytes) {
    Ok(_) => abort("truncated option must not decode")
    Err(Truncated(_)) => ()
    Err(other) => abort("unexpected error: \{other}")
  }
}

///|
test "hex helpers roundtrip and reject bad input" {
  let data = b"\x00\x0f\xa0\xff"
  assert_eq(hex_encode(data), "000fa0ff")
  let back = hex_decode("00:0f a0 ff").unwrap()
  assert_eq(hex_encode(back), "000fa0ff")
  match hex_decode("abc") {
    Ok(_) => abort("odd digits must not decode")
    Err(_) => ()
  }
  match hex_decode("zz") {
    Ok(_) => abort("non hex characters must not decode")
    Err(_) => ()
  }
}
