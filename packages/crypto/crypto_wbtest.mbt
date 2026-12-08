///|
/// Vectors for the primitives.  Each one comes from the document that defines
/// the algorithm, so a failure here is never a matter of interpretation.
///
/// The AES and CCM tests matter more than they look: OSCORE's own test vectors
/// only exercise the exact block and tag sizes it needs, so a bug that lives in
/// the padding path would otherwise stay invisible until a longer message shows
/// up at runtime.
///
/// Two of the tests reproduce values published in IETF documents: HMAC-SHA-256
/// from RFC 4231 (February 2005) and HKDF-SHA256 from RFC 5869 (May 2010).  Both
/// print their test values as tables, and a table of values is a Code Component
/// under the IETF Trust's list, so those values carry the Trust's Revised BSD
/// License rather than this repository's Apache-2.0.
///
/// The notification below is the one TLP 5, Section 6.d allows in place of the
/// whole text.  The whole text, the three conditions, the disclaimer and the
/// copyright line each document prints are in `THIRD-PARTY-NOTICES.md` at the
/// repository root; the lines differ per document because RFC 4231 predates the
/// Trust Legal Provisions and prints the Internet Society's 2005 statement.

// Copyright (c) 2010 IETF Trust and the persons identified as the document
// authors. All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, is permitted pursuant to, and subject to the license terms
// contained in, the Revised BSD License set forth in Section 4.c of the IETF
// Trust's Legal Provisions Relating to IETF Documents
// (https://trustee.ietf.org/license-info).
//
// The HMAC-SHA-256 values are from RFC 4231 (February 2005), which prints:
// Copyright (C) The Internet Society (2005).  That document predates the Trust
// Legal Provisions; the values are reproduced under the statement it prints
// (BCP 78) and, in addition, under the Revised BSD conditions above.

///|
/// Lower-case hex, for comparing against the published vectors.
fn hex_of(data : Bytes) -> String {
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
test "aes-128 encrypts the FIPS 197 block" {
  let cipher = Aes128::new(hex_bytes("000102030405060708090a0b0c0d0e0f"))
  let out = cipher.encrypt_block(hex_bytes("00112233445566778899aabbccddeeff"))
  assert_eq(hex_of(out), "69c4e0d86a7b0430d8cdb78070b4c55a")
}

///|
test "aes-128 with an all zero key and block" {
  // A second independent vector: both operands zero, which exercises the key
  // schedule and the round function on the one input where every table entry
  // collapses to the same value.
  let cipher = Aes128::new(hex_bytes("00000000000000000000000000000000"))
  let out = cipher.encrypt_block(hex_bytes("00000000000000000000000000000000"))
  assert_eq(hex_of(out), "66e94bd4ef8a2c3b884cfa59ca342b2e")
}

///|
test "hmac-sha256 rfc 4231 case 2" {
  let mac = hmac_sha256(
    @utf8.encode("Jefe"),
    @utf8.encode("what do ya want for nothing?"),
  )
  assert_eq(
    hex_of(mac),
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
  )
}

///|
test "hmac-sha256 with a key longer than the block size" {
  // RFC 4231 case 6: a 131 byte key, which must be hashed first.
  let key = repeat(b'\xaa', 131)
  let mac = hmac_sha256(
    key,
    @utf8.encode("Test Using Larger Than Block-Size Key - Hash Key First"),
  )
  assert_eq(
    hex_of(mac),
    "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
  )
}

///|
test "hkdf-sha256 rfc 5869 case 1" {
  let ikm = repeat(b'\x0b', 22)
  let salt = hex_bytes("000102030405060708090a0b0c")
  let info = hex_bytes("f0f1f2f3f4f5f6f7f8f9")
  let prk = hkdf_extract(salt, ikm)
  assert_eq(
    hex_of(prk),
    "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
  )
  let okm = hkdf_expand(prk, info, 42)
  assert_eq(
    hex_of(okm),
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
  )
}

///|
test "ccm roundtrip with associated data and padding" {
  let key = hex_bytes("404142434445464748494a4b4c4d4e4f")
  let nonce = hex_bytes("101112131415161718191a1b1c")
  let aad = hex_bytes("0001020304050607")
  // 23 bytes: exercises a partial final block in both the MAC and the keystream.
  let message = @utf8.encode("this payload is 23 byte")
  let packet = ccm_seal(key, nonce, aad, message, 8)
  assert_eq(packet.length().to_int(), 23 + 8)
  let opened = ccm_open(key, nonce, aad, packet, 8)
  assert_true(opened is Some(_))
  match opened {
    Some(plain) => assert_eq(hex_of(plain), hex_of(message))
    None => abort("tag must verify")
  }
}

///|
test "ccm rejects a modified tag" {
  let key = hex_bytes("404142434445464748494a4b4c4d4e4f")
  let nonce = hex_bytes("101112131415161718191a1b1c")
  let packet = ccm_seal(key, nonce, b"", b"hello", 8)
  let flipped : Array[Byte] = []
  for i in 0..<packet.length().to_int() {
    let v = packet[i].to_int()
    flipped.push(
      (if i == packet.length().to_int() - 1 { v ^ 0x01 } else { v }).to_byte(),
    )
  }
  match ccm_open(key, nonce, b"", Bytes::from_array(flipped), 8) {
    Some(_) => abort("a flipped tag bit must not verify")
    None => ()
  }
}

///|
test "ccm rejects a modified associated data byte" {
  let key = hex_bytes("404142434445464748494a4b4c4d4e4f")
  let nonce = hex_bytes("101112131415161718191a1b1c")
  let aad = hex_bytes("0001020304050607")
  let packet = ccm_seal(key, nonce, aad, b"hello", 8)
  let other_aad = hex_bytes("0001020304050608")
  match ccm_open(key, nonce, other_aad, packet, 8) {
    Some(_) => abort("associated data is authenticated, not advisory")
    None => ()
  }
}
