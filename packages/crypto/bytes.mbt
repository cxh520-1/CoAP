///|
/// Small byte helpers shared by the primitives in this package.
///
/// They are deliberately explicit loops rather than clever one-liners: the
/// point of this package is that a reader can check each step against the
/// specification, and the inputs are always tiny (keys, nonces, tags).

///|
/// Concatenate two byte strings.
pub fn cat(a : Bytes, b : Bytes) -> Bytes {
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
/// Copy of `data[start..end)`.
pub fn cut(data : Bytes, start : Int32, end : Int32) -> Bytes {
  let n = data.length().to_int()
  let lo = if start < 0 { 0 } else if start > n { n } else { start }
  let hi = if end < lo { lo } else if end > n { n } else { end }
  let out : Array[Byte] = []
  for i in lo..<hi {
    out.push(data[i])
  }
  Bytes::from_array(out)
}

///|
/// Byte-wise exclusive or of two equal length strings.
pub fn xor(a : Bytes, b : Bytes) -> Bytes {
  let n = if a.length() < b.length() {
    a.length().to_int()
  } else {
    b.length().to_int()
  }
  let out : Array[Byte] = []
  for i in 0..<n {
    out.push((a[i].to_int() ^ b[i].to_int()).to_byte())
  }
  Bytes::from_array(out)
}

///|
/// `count` copies of one byte.
pub fn repeat(b : Byte, count : Int32) -> Bytes {
  let out : Array[Byte] = []
  for _ in 0..<count {
    out.push(b)
  }
  Bytes::from_array(out)
}

///|
/// Value of a hexadecimal digit, or 0 for anything else.
fn nibble(c : Byte) -> Int32 {
  let v = c.to_int()
  if v >= 0x30 && v <= 0x39 {
    v - 0x30
  } else if v >= 0x61 && v <= 0x66 {
    v - 0x61 + 10
  } else if v >= 0x41 && v <= 0x46 {
    v - 0x41 + 10
  } else {
    0
  }
}

///|
/// Parse a hexadecimal string into bytes, ignoring spaces and colons so that
/// tables and test vectors can be pasted from the specification verbatim.
pub fn hex_bytes(hex : String) -> Bytes {
  let src = @utf8.encode(hex)
  let out : Array[Byte] = []
  let mut hi = -1
  for i in 0..<src.length().to_int() {
    let c = src[i]
    if c == b' ' || c == b':' || c == b'\n' {
      continue
    }
    let v = nibble(c)
    if hi < 0 {
      hi = v
    } else {
      out.push(((hi << 4) | v).to_byte())
      hi = -1
    }
  }
  Bytes::from_array(out)
}

///|
/// True when two byte strings are identical.
pub fn same(a : Bytes, b : Bytes) -> Bool {
  if a.length() != b.length() {
    return false
  }
  for i in 0..<a.length().to_int() {
    if a[i] != b[i] {
      return false
    }
  }
  true
}
