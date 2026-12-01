///|
/// The handful of CBOR items OSCORE needs (RFC 8949).
///
/// OSCORE never transports a general CBOR document: it builds two fixed
/// structures, the key derivation `info` array and the `aad_array`, both of
/// which contain only unsigned integers, byte strings, text strings, null and
/// arrays.  Encoding them by hand keeps the dependency surface at zero and, more
/// importantly, keeps the byte layout visible next to the specification text.
///
/// The decoders are deliberately absent: nothing in this package ever parses
/// attacker-controlled CBOR, and a parser that is never exercised is a liability
/// rather than a feature.

///|
/// CBOR initial byte plus argument for the given major type and length.
fn head(major : Int32, len : Int32) -> Bytes {
  let m = major << 5
  if len < 24 {
    Bytes::from_array([(m | len).to_byte()])
  } else if len < 0x100 {
    Bytes::from_array([(m | 24).to_byte(), len.to_byte()])
  } else if len < 0x10000 {
    Bytes::from_array([
      (m | 25).to_byte(),
      ((len >> 8) & 0xFF).to_byte(),
      (len & 0xFF).to_byte(),
    ])
  } else {
    Bytes::from_array([
      (m | 26).to_byte(),
      ((len >> 24) & 0xFF).to_byte(),
      ((len >> 16) & 0xFF).to_byte(),
      ((len >> 8) & 0xFF).to_byte(),
      (len & 0xFF).to_byte(),
    ])
  }
}

///|
/// A byte string.
pub fn cbor_bytes(value : Bytes) -> Bytes {
  @crypto.cat(head(2, value.length().to_int()), value)
}

///|
/// A text string.
pub fn cbor_text(value : String) -> Bytes {
  // Major type 3, not 2: a text string and a byte string with the same
  // contents encode differently, and OSCORE's key derivation depends on it.
  let encoded = @utf8.encode(value)
  @crypto.cat(head(3, encoded.length().to_int()), encoded)
}

///|
/// An unsigned integer.
pub fn cbor_uint(value : Int32) -> Bytes {
  head(0, value)
}

///|
/// The null value, used for an absent identifier context.
pub fn cbor_null() -> Bytes {
  Bytes::from_array([b'\xf6'])
}

///|
/// An array header of `count` elements.
pub fn cbor_array(count : Int32) -> Bytes {
  head(4, count)
}
