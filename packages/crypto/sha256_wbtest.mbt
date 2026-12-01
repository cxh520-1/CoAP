///|
/// Lower-case hex, so the vectors can be pasted from the specification.
fn test_hex(data : Bytes) -> String {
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
/// Copy of a slice, so a test can feed one message in several chunks.
fn test_slice(data : Bytes, start : Int32, end : Int32) -> Bytes {
  let out : Array[Byte] = []
  for i in start..<end {
    out.push(data[i])
  }
  Bytes::from_array(out)
}

///|
/// SHA-256 test vectors from FIPS 180-4 and the NIST example suite.
///
/// These pin the two details that are easy to get wrong in a hand written
/// implementation: unsigned right shifts and 32 bit wraparound on addition.  A
/// single wrong shift still produces a plausible looking digest, so comparing
/// against the published hex is the only cheap way to know.
test "sha256 of the empty message" {
  assert_eq(
    test_hex(sha256(b"")),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  )
}

///|
test "sha256 of abc" {
  assert_eq(
    test_hex(sha256(b"abc")),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  )
}

///|
test "sha256 of the 448 bit NIST message" {
  // 448 bits is the length that forces the padding into a second block.
  let msg = @utf8.encode(
    "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
  )
  assert_eq(
    test_hex(sha256(msg)),
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
  )
}

///|
test "sha256 of a million a" {
  let chunk = @utf8.encode(
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  )
  let h = Sha256::new()
  for _ in 0..<15625 {
    h.update(chunk)
  }
  assert_eq(
    test_hex(h.finish()),
    "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
  )
}

///|
test "update in pieces equals one shot" {
  let data = @utf8.encode("The quick brown fox jumps over the lazy dog")
  let h = Sha256::new()
  h.update(test_slice(data, 0, 7))
  h.update(test_slice(data, 7, 30))
  h.update(test_slice(data, 30, data.length().to_int()))
  assert_eq(
    test_hex(h.finish()),
    "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592",
  )
}
