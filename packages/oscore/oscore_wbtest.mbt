///|
/// RFC 8613 appendix C test vectors.
///
/// These are the reason this package can claim to implement OSCORE rather than
/// something that looks like OSCORE.  Every value is copied from the published
/// vectors, so a wrong alignment in the nonce, a swapped key, a missing flag or
/// an extra byte in the AAD shows up as a byte mismatch instead of as a vague
/// "does not decrypt" at runtime.
///
/// The values themselves are Code Components extracted from RFC 8613, so they
/// carry the IETF Trust's Revised BSD License rather than this repository's
/// Apache-2.0.  The notification below is the one TLP 5, Section 6.d allows in
/// place of the whole text; the whole text, the conditions and the disclaimer
/// are in `THIRD-PARTY-NOTICES.md` at the repository root.

// Copyright (c) 2019 IETF Trust and the persons identified as the authors of
// the code. All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, is permitted pursuant to, and subject to the license terms
// contained in, the Revised BSD License set forth in Section 4.c of the IETF
// Trust's Legal Provisions Relating to IETF Documents
// (https://trustee.ietf.org/license-info).

///|
/// Local hex helper, so the assertions read like the RFC.
fn oscore_hex(data : Bytes) -> String {
  let digits = b"0123456789abcdef"
  let out : Array[Byte] = []
  for i in 0..<data.length().to_int() {
    let v = data[i].to_int()
    out.push(digits[v >> 4])
    out.push(digits[v & 0xF])
  }
  @utf8.decode_lossy(Bytes::from_array(out)[:])
}

///|
/// The master secret shared by every appendix C vector.
fn master_secret() -> Bytes {
  @crypto.hex_bytes("0102030405060708090a0b0c0d0e0f10")
}

///|
/// C.1: key derivation with a master salt.  The client of the vector has an
/// empty sender identifier, which is why the sender key here is the one C.4
/// uses to encrypt.
test "c.1 key derivation with master salt" {
  let ctx = SecurityContext::new(
    master_secret(),
    @crypto.hex_bytes("9e7ca92223786340"),
    b"",
    @crypto.hex_bytes("01"),
    b"",
  )
  assert_eq(oscore_hex(ctx.sender_key()), "f0910ed7295e6ad4b54fc793154302ff")
  assert_eq(oscore_hex(ctx.recipient_key()), "ffb14e093c94c9cac9471648b4f98710")
  assert_eq(oscore_hex(ctx.common_iv()), "4622d4dd6d944168eefb54987c")
}

///|
/// C.2: key derivation without a master salt.
test "c.2 key derivation without master salt" {
  let ctx = SecurityContext::new(
    master_secret(),
    b"",
    @crypto.hex_bytes("00"),
    @crypto.hex_bytes("01"),
    b"",
  )
  assert_eq(oscore_hex(ctx.sender_key()), "321b26943253c7ffb6003b0b64d74041")
  assert_eq(oscore_hex(ctx.recipient_key()), "e57b5635815177cd679ab4bcec9d7dda")
  assert_eq(oscore_hex(ctx.common_iv()), "be35ae297d2dace910c52e99f9")
}

///|
/// C.3: key derivation with an 8 byte identifier context.
test "c.3 key derivation with id context" {
  let ctx = SecurityContext::new(
    master_secret(),
    @crypto.hex_bytes("9e7ca92223786340"),
    b"",
    @crypto.hex_bytes("01"),
    @crypto.hex_bytes("37cbf3210017a2d3"),
  )
  assert_eq(oscore_hex(ctx.sender_key()), "af2a1300a5e95788b356336eeecd2b92")
  assert_eq(oscore_hex(ctx.recipient_key()), "e39a0c7c77b43f03b4b39ab9a268699f")
  assert_eq(oscore_hex(ctx.common_iv()), "2ca58fb85ff1b81c0b7181b85e")
}

///|
/// The client context of C.4: sequence number 20, empty sender identifier.
fn c4_client() -> SecurityContext {
  let ctx = SecurityContext::new(
    master_secret(),
    @crypto.hex_bytes("9e7ca92223786340"),
    b"",
    @crypto.hex_bytes("01"),
    b"",
  )
  ctx.set_sender_sequence(20)
  ctx
}

///|
/// The server side of C.4/C.7/C.8: identifier 0x01, empty recipient.
fn c4_server() -> SecurityContext {
  let ctx = SecurityContext::new(
    master_secret(),
    @crypto.hex_bytes("9e7ca92223786340"),
    @crypto.hex_bytes("01"),
    b"",
    b"",
  )
  ctx.set_sender_sequence(0)
  ctx
}

///|
/// The unprotected request used by C.4, C.5 and the response vectors: a GET for
/// `coap://localhost/tv1`.
fn unprotected_request() -> @wire.Message {
  match
    @wire.Message::decode(
      @crypto.hex_bytes("44015d1f00003974396c6f63616c686f737483747631"),
    ) {
    Ok(msg) => msg
    Err(_) => abort("the request vector must decode")
  }
}

///|
/// C.4: protecting a request.  The Partial IV is 0x14, the OSCORE option is
/// 0x0914 and the ciphertext carries the tag.
test "c.4 protect a request" {
  let secured = protect_request(c4_client(), unprotected_request())
  assert_eq(oscore_hex(secured.piv()), "14")
  match secured.message().encode() {
    Ok(wire) =>
      assert_eq(
        oscore_hex(wire),
        "44025d1f00003974396c6f63616c686f7374620914ff612f1092f1776f1c1668b3825e",
      )
    Err(_) => abort("the protected message must encode")
  }
}

///|
/// C.4 in reverse: the server recovers the original request, including the
/// Uri-Path option that travelled inside the ciphertext.
test "c.4 unprotect a request" {
  let outer = match
    @wire.Message::decode(
      @crypto.hex_bytes(
        "44025d1f00003974396c6f63616c686f7374620914ff612f1092f1776f1c1668b3825e",
      ),
    ) {
    Ok(msg) => msg
    Err(_) => abort("the protected vector must decode")
  }
  let opened = match unprotect_request(c4_server(), outer) {
    Ok(opened) => opened
    Err(_) => abort("the vector must authenticate")
  }
  assert_eq(oscore_hex(opened.piv()), "14")
  let inner = opened.message()
  assert_eq(inner.code().bits(), 1)
  assert_eq(inner.uri_path(), "/tv1")
  let host = match inner.option(3) {
    Some(opt) => opt.text_value()
    None => ""
  }
  assert_eq(host, "localhost")
}

///|
/// C.5: the same request under the context of C.2, which has a one byte sender
/// identifier, so the option grows to three bytes.
test "c.5 protect a request with a one byte kid" {
  let ctx = SecurityContext::new(
    master_secret(),
    b"",
    @crypto.hex_bytes("00"),
    @crypto.hex_bytes("01"),
    b"",
  )
  ctx.set_sender_sequence(20)
  let request = match
    @wire.Message::decode(
      @crypto.hex_bytes("440171c30000b932396c6f63616c686f737483747631"),
    ) {
    Ok(msg) => msg
    Err(_) => abort("the c.5 request vector must decode")
  }
  let secured = protect_request(ctx, request)
  let outer = secured.message()
  // Appendix C.5 prints 0.01 as the outer code, which contradicts the normative
  // rule in section 4.1.3.1: "the Outer Code SHALL be set to 0.02 (POST) for
  // requests".  The code byte is compared per the specification and the rest of
  // the message per the appendix.
  assert_eq(outer.code().bits(), 2)
  assert_eq(oscore_hex(outer.payload()), "4ed339a5a379b0b8bc731fffb0")
  let option = match outer.option(OPT_OSCORE) {
    Some(opt) => oscore_hex(opt.value())
    None => abort("the protected message must carry the OSCORE option")
  }
  assert_eq(option, "091400")
}

///|
/// C.7: a response that reuses the nonce of the request, so its OSCORE option is
/// empty and it is also short enough to leave the payload marker in place.
test "c.7 protect a response by reusing the request nonce" {
  let request = {
    message: unprotected_request(),
    piv: @crypto.hex_bytes("14"),
    kid: b"",
  }
  let response = match
    @wire.Message::decode(
      @crypto.hex_bytes("64455d1f00003974ff48656c6c6f20576f726c6421"),
    ) {
    Ok(msg) => msg
    Err(_) => abort("the response vector must decode")
  }
  let secured = protect_response(c4_server(), request, response)
  match secured.message().encode() {
    Ok(wire) =>
      assert_eq(
        oscore_hex(wire),
        "64445d1f0000397490ffdbaad1e9a7e7b2a813d3c31524378303cdafae119106",
      )
    Err(_) => abort("the protected message must encode")
  }
}

///|
/// C.8: a notification, which mints its own Partial IV 0x00 and therefore has a
/// two byte option.
test "c.8 protect a notification with its own piv" {
  let request = {
    message: unprotected_request(),
    piv: @crypto.hex_bytes("14"),
    kid: b"",
  }
  let response = match
    @wire.Message::decode(
      @crypto.hex_bytes("64455d1f00003974ff48656c6c6f20576f726c6421"),
    ) {
    Ok(msg) => msg
    Err(_) => abort("the response vector must decode")
  }
  let secured = protect_notification(c4_server(), request, response)
  match secured.message().encode() {
    Ok(wire) =>
      assert_eq(
        oscore_hex(wire),
        "64445d1f00003974920100ff4d4c13669384b67354b2b6175ff4b8658c666a6cf88e",
      )
    Err(_) => abort("the protected message must encode")
  }
}

///|
/// The client opens both response shapes: the one that reused its nonce and the
/// one that carried a Partial IV of its own.
test "c.7 and c.8 responses open on the client" {
  let client = c4_client()
  let request = {
    message: unprotected_request(),
    piv: @crypto.hex_bytes("14"),
    kid: b"",
  }
  for
    wire in [
      "64445d1f0000397490ffdbaad1e9a7e7b2a813d3c31524378303cdafae119106", "64445d1f00003974920100ff4d4c13669384b67354b2b6175ff4b8658c666a6cf88e",
    ] {
    let outer = match @wire.Message::decode(@crypto.hex_bytes(wire)) {
      Ok(msg) => msg
      Err(_) => abort("the response vector must decode")
    }
    let opened = match unprotect_response(client, request, outer) {
      Ok(opened) => opened
      Err(_) => abort("the response must authenticate")
    }
    assert_eq(opened.message().code().bits(), 0x45)
    assert_eq(
      opened.message().payload().to_string(),
      b"Hello World!".to_string(),
    )
  }
}

///|
/// A single flipped bit anywhere in the ciphertext must be rejected, which is
/// the whole point of the tag.
test "a tampered ciphertext is rejected" {
  let outer = match
    @wire.Message::decode(
      @crypto.hex_bytes(
        "44025d1f00003974396c6f63616c686f7374620914ff612f1092f1776f1c1668b3825e",
      ),
    ) {
    Ok(msg) => msg
    Err(_) => abort("the protected vector must decode")
  }
  let payload = outer.payload()
  let tampered : Array[Byte] = []
  for i in 0..<payload.length().to_int() {
    tampered.push(
      (if i == 0 { payload[i].to_int() ^ 0x01 } else { payload[i].to_int() }).to_byte(),
    )
  }
  let broken = outer.with_payload(Bytes::from_array(tampered))
  match unprotect_request(c4_server(), broken) {
    Ok(_) => abort("a modified ciphertext must not authenticate")
    Err(_) => ()
  }
}

///|
/// The option codec round trips, and rejects the reserved encodings.
test "oscore option roundtrip and rejections" {
  let option = OscoreOption::new(
    @crypto.hex_bytes("14"),
    @crypto.hex_bytes("00"),
  )
  let encoded = option.encode()
  assert_eq(oscore_hex(encoded), "091400")
  match OscoreOption::decode(encoded) {
    Some(decoded) => {
      assert_eq(oscore_hex(decoded.piv()), "14")
      assert_eq(oscore_hex(decoded.kid()), "00")
    }
    None => abort("the encoding must decode")
  }
  // SZX style length 6 is reserved for a Future Partial IV.
  match OscoreOption::decode(@crypto.hex_bytes("06")) {
    Some(_) => abort("a six byte Partial IV is reserved")
    None => ()
  }
  // Reserved flag bits must be zero.
  match OscoreOption::decode(@crypto.hex_bytes("e1")) {
    Some(_) => abort("reserved flag bits must be rejected")
    None => ()
  }
  assert_eq(oscore_hex(OscoreOption::empty().encode()), "")
}

///|
/// The replay window accepts a forward jump, rejects a duplicate and drops
/// anything that fell out of the 32 message window.
test "replay window" {
  let window = ReplayWindow::new()
  assert_true(window.accept(0))
  assert_true(window.accept(1))
  assert_true(!window.accept(1))
  assert_true(window.accept(40))
  // 39 is inside the window and has not arrived yet, so it is still fresh.
  assert_true(window.accept(39))
  assert_true(!window.accept(39))
  // 5 fell out of the 32 message window and is rejected rather than accepted
  // as a very late arrival.
  assert_true(!window.accept(5))
  assert_true(window.accept(41))
  assert_eq(window.highest(), 41)
}
