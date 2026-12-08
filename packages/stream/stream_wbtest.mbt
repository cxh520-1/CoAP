///|
/// RFC 8323 framing, signalling and connection lifecycle.
///
/// The one value in this file that comes from the document is the frame in
/// figure 5: `01 43 7f`.  It is what the figure prints and what this encoder
/// emits for that message, which is the point of asserting it — a wrong length
/// field, a wrong token length or a stray option marker shows up here, where the
/// specification leaves nothing to interpret.
///
/// Those octets are a table of values, which the IETF Trust lists as a Code
/// Component, so they carry the Trust's Revised BSD License rather than this
/// repository's Apache-2.0.  The notification below is the one TLP 5, Section
/// 6.d allows in place of the whole text; the whole text, the conditions, the
/// disclaimer and the copyright line RFC 8323 prints are in
/// `THIRD-PARTY-NOTICES.md` at the repository root.

// Copyright (c) 2018 IETF Trust and the persons identified as the document
// authors. All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, is permitted pursuant to, and subject to the license terms
// contained in, the Revised BSD License set forth in Section 4.c of the IETF
// Trust's Legal Provisions Relating to IETF Documents
// (https://trustee.ietf.org/license-info).

///|
fn payload_of(n : Int32) -> Bytes {
  let out : Array[Byte] = []
  for i in 0..<n {
    out.push(@wire.int_byte(i % 251))
  }
  Bytes::from_array(out)
}

///|
/// A connection that already exchanged CSMs, the state every other test needs
/// before it can carry application messages.
fn opened(now : Int32) -> Connection {
  let connection = Connection::new()
  let _ = connection.on_message(csm(1152, true), now)
  connection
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
  assert_eq(connection.state(), Connecting)
  match connection.on_message(list[0], 0) {
    PeerCsm(size, block_wise) => {
      assert_eq(size, 1152)
      assert_eq(block_wise, true)
    }
    _ => abort("expected a CSM event")
  }
  assert_true(connection.csm_received())
  assert_eq(connection.remote_max_size(), 1152)
  assert_eq(connection.state(), Active)
  assert_true(connection.is_ready())
}

///|
test "an application message before the peer's CSM is a protocol violation" {
  let connection = Connection::new()
  // A Ping is a signalling message, but it is still not the required CSM.
  match connection.on_message(ping(b"\x01"), 0) {
    ProtocolViolation(text) => assert_true(text.contains("7.02"))
    _ => abort("a message before the CSM must be rejected")
  }
  assert_eq(connection.state(), Closing)
  assert_true(!connection.is_ready())
  // A CSM that arrives afterwards does not resurrect the connection.
  match connection.on_message(csm(1024, false), 10) {
    PeerCsm(_, _) => abort("the handshake already failed")
    _ => ()
  }
}

///|
test "an Abort may arrive before the CSM" {
  let connection = Connection::new()
  match connection.on_message(abort_message("no shared version"), 0) {
    Abort(text) => assert_eq(text, "no shared version")
    _ => abort("an early abort is legal")
  }
  assert_eq(connection.state(), Closed)
}

///|
test "ping is answered with a pong carrying the same token" {
  let request = ping(b"\x2a\x2a")
  let response = pong(request.token(), true)
  assert_eq(@wire.hex_encode(response.token()), "2a2a")
  assert_true(response.has_option(2))
  let connection = opened(0)
  match connection.on_message(request, 10) {
    Ping(token) => assert_eq(@wire.hex_encode(token), "2a2a")
    _ => abort("expected a ping")
  }
  match connection.on_message(response, 20) {
    Pong(token) => assert_eq(@wire.hex_encode(token), "2a2a")
    _ => abort("expected a pong")
  }
}

///|
test "an idle peer is probed and an unanswered probe is unresponsive" {
  // The CSM arrives at t=0, then the peer goes quiet.
  let connection = opened(0)
  assert_eq(connection.health(1000), Alive)
  // 29 s of silence is inside the interval: no probe yet.
  assert_true(connection.ping_due(29000) is None)
  let probe = connection.ping_due(30000).unwrap()
  assert_eq(probe.code().bits(), @wire.Code::ping().bits())
  // First probe of this connection gets token 0x0001.
  assert_eq(@wire.hex_encode(probe.token()), "0001")
  // One outstanding probe: no second Ping while waiting.
  assert_true(connection.ping_due(30500) is None)
  assert_eq(connection.health(30500), Checking)
  // The Pong arrives just inside PONG_TIMEOUT.
  match connection.on_message(pong(probe.token(), false), 38000) {
    Pong(token) => assert_eq(@wire.hex_encode(token), "0001")
    _ => abort("expected the pong")
  }
  assert_eq(connection.health(38000), Alive)
  // Silence resumes: probe again, then let it lapse.
  assert_true(connection.ping_due(60000) is None)
  let second = connection.ping_due(68000).unwrap()
  assert_eq(@wire.hex_encode(second.token()), "0002")
  assert_eq(connection.health(77000), Checking)
  assert_eq(connection.health(78000), Unresponsive)
}

///|
test "release drains the connection and abort closes it" {
  let connection = opened(0)
  match connection.on_message(release(), 10) {
    Release => ()
    _ => abort("expected a release")
  }
  assert_eq(connection.state(), Closing)
  // A closing connection never starts a new probe and is not reported alive.
  assert_true(connection.ping_due(120000) is None)
  assert_eq(connection.health(30), Closing)
  match connection.on_message(abort_message("bye"), 20) {
    Abort(text) => assert_eq(text, "bye")
    _ => abort("expected an abort")
  }
  assert_eq(connection.state(), Closed)
  assert_eq(connection.health(30), Closed)
  // Anything after the close is reported as such, not reclassified.
  match connection.on_message(csm(1152, false), 40) {
    Closed => ()
    _ => abort("a closed connection stays closed")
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
  match connection.on_message(list[0], 0) {
    Abort(text) => assert_eq(text, "bad CSM option")
    _ => abort("expected an abort")
  }
}

///|
test "requests and responses are classified by code class" {
  let connection = opened(0)
  match
    connection.on_message(
      @wire.Message::new(@wire.Non, @wire.Code::get(), 0, b""),
      10,
    ) {
    Request(_) => ()
    _ => abort("0.01 is a request")
  }
  match
    connection.on_message(
      @wire.Message::new(@wire.Non, @wire.Code::content(), 0, b""),
      20,
    ) {
    Response(_) => ()
    _ => abort("2.05 is a response")
  }
}

///|
test "a local close is recorded and stops probing" {
  let connection = opened(0)
  connection.start_closing()
  assert_eq(connection.state(), Closing)
  assert_true(connection.ping_due(60000) is None)
  connection.close()
  assert_eq(connection.state(), Closed)
  assert_eq(connection.health(60000), Closed)
}
