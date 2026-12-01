///|
/// Small deterministic generator.  The point is reproducible failures: a
/// failing case prints its seed, and the same seed always produces the same
/// message.  Values stay well inside `Int` range and never depend on the clock.
struct Rng {
  mut state : Int32
}

///|
fn Rng::new(seed : Int32) -> Rng {
  { state: seed % 65521 + 1, }
}

///|
fn Rng::next(self : Rng, bound : Int32) -> Int32 {
  self.state = (self.state * 25173 + 13849) % 65536
  if bound <= 0 {
    0
  } else {
    self.state % bound
  }
}

///|
fn Rng::bytes(self : Rng, len : Int32) -> Bytes {
  let out : Array[Byte] = []
  for _ in 0..<len {
    out.push(int_byte(self.next(256)))
  }
  Bytes::from_array(out)
}

///|
/// Boundary sizes for option values: the places where the 4 bit length field
/// escapes to one or two extension bytes.
fn interesting_lengths() -> Array[Int32] {
  [0, 1, 12, 13, 14, 255, 256, 268, 269, 270, 512, 1024]
}

///|
fn same_options(a : Array[CoapOption], b : Array[CoapOption]) -> Bool {
  if a.length() != b.length() {
    return false
  }
  for i in 0..<a.length().to_int() {
    if a[i].number() != b[i].number() {
      return false
    }
    if hex_encode(a[i].value()) != hex_encode(b[i].value()) {
      return false
    }
  }
  true
}

///|
test "generative roundtrip: 300 pseudo-random messages survive encode/decode" {
  let rng = Rng::new(20261201)
  let lengths = interesting_lengths()
  for case_no in 0..<300 {
    let token_len = rng.next(9)
    let token = rng.bytes(token_len)
    let typ = match rng.next(4) {
      0 => Con
      1 => Non
      2 => Ack
      _ => Rst
    }
    let code = Code::new(rng.next(256))
    let message_id = rng.next(0x10000)
    let option_count = rng.next(6)
    let mut message = Message::new(typ, code, message_id, token)
    let mut number = rng.next(20)
    for _ in 0..<option_count {
      let value_len = lengths[rng.next(lengths.length().to_int())]
      message = message.add_option(
        CoapOption::new(number, rng.bytes(value_len)),
      )
      // Keep the numbers ordered, which is also what the decoder produces.
      number = number + rng.next(300) + 1
    }
    let payload_len = match rng.next(4) {
      0 => 0
      1 => rng.next(13)
      2 => rng.next(300)
      _ => rng.next(1100)
    }
    message = message.with_payload(rng.bytes(payload_len))
    let wire = match message.encode() {
      Ok(bytes) => bytes
      Err(err) => abort("case \{case_no}: encode failed: \{err}")
    }
    let decoded = match Message::decode(wire) {
      Ok(msg) => msg
      Err(err) => abort("case \{case_no}: decode failed: \{err}")
    }
    assert_eq(decoded.typ(), typ)
    assert_eq(decoded.code().bits(), code.bits())
    assert_eq(decoded.message_id(), message_id)
    assert_eq(hex_encode(decoded.token()), hex_encode(token))
    assert_true(same_options(decoded.options(), message.options()))
    assert_eq(hex_encode(decoded.payload()), hex_encode(message.payload()))
    // Re-encoding the decoded message must reproduce the same bytes: the codec
    // is a canonical form, not merely a lossless one.
    let again = match decoded.encode() {
      Ok(bytes) => bytes
      Err(err) => abort("case \{case_no}: re-encode failed: \{err}")
    }
    assert_eq(hex_encode(again), hex_encode(wire))
  }
}
