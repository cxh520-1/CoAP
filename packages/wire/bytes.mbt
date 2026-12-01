///|
/// Unsigned value of one byte, widened to `Int` so that arithmetic does not
/// have to carry the `Byte`/`Int32` types around.
pub fn byte_int(b : Byte) -> Int {
  b.to_int().to_int()
}

///|
/// Mask a value into the `0..=255` range and convert it to a byte.
pub fn int_byte(v : Int) -> Byte {
  (v & 0xFF).to_byte()
}

///|
/// Copy of `data[start..end)`.  The result owns its storage, so it stays
/// valid after the source buffer is dropped.
pub fn slice_bytes(data : Bytes, start : Int, end : Int) -> Bytes {
  let n = data.length().to_int()
  let lo = if start < 0 {
    0
  } else if start > n {
    n
  } else {
    start
  }
  let hi = if end < lo {
    lo
  } else if end > n {
    n
  } else {
    end
  }
  let out : Array[Byte] = []
  let mut i = lo
  while i < hi {
    out.push(data[i])
    i = i + 1
  }
  Bytes::from_array(out)
}

///|
/// Lower-case hexadecimal, the form used by `coap-client` style traces and by
/// the demo program.
pub fn hex_encode(data : Bytes) -> String {
  let buf = @buffer.Buffer(capacity=32)
  let n = data.length().to_int()
  let mut i = 0
  while i < n {
    buf.write_utf8(data[i].to_hex())
    i = i + 1
  }
  bytes_text(buf.to_bytes())
}

///|
/// Parse a hexadecimal string, ignoring `:` separators and spaces so that
/// traces can be pasted verbatim into tests.
pub fn hex_decode(text : String) -> Result[Bytes, String] {
  let src = @utf8.encode(text)
  let out : Array[Byte] = []
  let mut hi = -1
  for i in 0..<src.length().to_int() {
    let c = byte_int(src[i])
    if c == 0x3A || c == 0x20 || c == 0x09 {
      continue
    }
    let v = if c >= 0x30 && c <= 0x39 {
      c - 0x30
    } else if c >= 0x61 && c <= 0x66 {
      c - 0x61 + 10
    } else if c >= 0x41 && c <= 0x46 {
      c - 0x41 + 10
    } else {
      return Err("not a hex digit: \{c}")
    }
    if hi < 0 {
      hi = v
    } else {
      out.push(int_byte((hi << 4) | v))
      hi = -1
    }
  }
  if hi >= 0 {
    return Err("odd number of hex digits")
  }
  Ok(Bytes::from_array(out))
}

///|
/// Concatenate two byte strings.
pub fn concat_bytes(a : Bytes, b : Bytes) -> Bytes {
  let out : Array[Byte] = []
  for i in 0..<a.length().to_int() {
    out.push(a[i])
  }
  for i in 0..<b.length().to_int() {
    out.push(b[i])
  }
  Bytes::from_array(out)
}

///|
/// Byte-wise equality; `Bytes` already implements `Eq`, this is a named
/// helper for call sites that read better with a verb.
pub fn bytes_equal(a : Bytes, b : Bytes) -> Bool {
  a.length() == b.length() && a == b
}

///|
/// Decode bytes as UTF-8, replacing malformed sequences instead of raising.
/// CoAP option values are opaque, so a peer may legitimately send bytes that
/// are not valid text; the decoder must not abort in that case.
pub fn bytes_text(data : Bytes) -> String {
  @utf8.decode_lossy(data[:])
}
