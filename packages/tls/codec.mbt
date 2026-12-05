///|
/// Byte helpers shared by the TLS and DTLS codecs in this package.
///
/// Every structure in TLS is either a fixed-width big-endian integer or a byte
/// string with a one or two byte length in front, so the whole decoder is one
/// primitive: read n bytes, or run out.  `Reader` reports running out by
/// clearing its `ok` flag instead of raising, because its input is the peer's
/// bytes and a truncated structure is something the caller reports, not a
/// crash.

///|
/// Copy of `data[start..end)`, clamped to what `data` actually holds.
fn slice(data : Bytes, start : Int32, end : Int32) -> Bytes {
  let n = data.length()
  let lo = if start < 0 { 0 } else if start > n { n } else { start }
  let hi = if end < lo { lo } else if end > n { n } else { end }
  let out : Array[Byte] = []
  for i in lo..<hi {
    out.push(data[i])
  }
  Bytes::from_array(out)
}

///|
/// Concatenate the parts, in order.
fn concat(parts : Array[Bytes]) -> Bytes {
  let out : Array[Byte] = []
  for part in parts {
    let n = part.length()
    for i in 0..<n {
      out.push(part[i])
    }
  }
  Bytes::from_array(out)
}

///|
/// A two byte big-endian integer.
fn be16(value : Int32) -> Bytes {
  Bytes::from_array([((value >> 8) & 0xFF).to_byte(), (value & 0xFF).to_byte()])
}

///|
/// A three byte big-endian integer, the width of a handshake length and of a
/// DTLS fragment offset.
fn be24(value : Int32) -> Bytes {
  Bytes::from_array([
    ((value >> 16) & 0xFF).to_byte(),
    ((value >> 8) & 0xFF).to_byte(),
    (value & 0xFF).to_byte(),
  ])
}

///|
/// A byte string with a one byte length in front.
fn vec8(data : Bytes) -> Bytes {
  concat([Bytes::from_array([(data.length() & 0xFF).to_byte()]), data])
}

///|
/// A byte string with a two byte length in front.
fn vec16(data : Bytes) -> Bytes {
  concat([be16(data.length()), data])
}

///|
/// A cursor over a peer-supplied buffer.
///
/// All reads are total: a read past the end clears `ok` and yields a zero
/// value, so a decoder can read its fields in order and check `ok` once.  That
/// keeps the decoders readable -- they mirror the specification's structure --
/// without any of them being able to index out of bounds.
priv struct Reader {
  data : Bytes
  mut pos : Int32
  mut ok : Bool
}

///|
/// A reader positioned at the start of `data`.
fn Reader::new(data : Bytes) -> Reader {
  { data, pos: 0, ok: true, }
}

///|
/// Bytes not yet consumed.
fn Reader::remaining(self : Reader) -> Int32 {
  self.data.length() - self.pos
}

///|
/// Consume `n` bytes.  Clears `ok` and returns nothing if the buffer is short.
fn Reader::bytes(self : Reader, n : Int32) -> Bytes {
  if n < 0 || self.remaining() < n {
    self.ok = false
    return b""
  }
  let from = self.pos
  self.pos = self.pos + n
  slice(self.data, from, from + n)
}

///|
/// One byte as an integer.
fn Reader::u8(self : Reader) -> Int32 {
  let b = self.bytes(1)
  if self.ok {
    b[0].to_int()
  } else {
    0
  }
}

///|
/// Two bytes as a big-endian integer.
fn Reader::u16(self : Reader) -> Int32 {
  let b = self.bytes(2)
  if self.ok {
    (b[0].to_int() << 8) | b[1].to_int()
  } else {
    0
  }
}

///|
/// A one-byte-length-prefixed byte string.
fn Reader::vec8(self : Reader) -> Bytes {
  let n = self.u8()
  if self.ok {
    self.bytes(n)
  } else {
    b""
  }
}

///|
/// A two-byte-length-prefixed byte string.
fn Reader::vec16(self : Reader) -> Bytes {
  let n = self.u16()
  if self.ok {
    self.bytes(n)
  } else {
    b""
  }
}

///|
/// An eight byte sequence number: a two byte epoch followed by six bytes of
/// counter.  TLS uses only the counter, but keeping the epoch in the same
/// eight bytes means the record protection has one layout for both transports.
fn seq_bytes(epoch : Int32, seq : Int64) -> Bytes {
  let out : Array[Byte] = [
    ((epoch >> 8) & 0xFF).to_byte(),
    (epoch & 0xFF).to_byte(),
  ]
  let mut shift = 40
  while shift >= 0 {
    out.push(((seq >> shift) & 0xFFL).to_int().to_byte())
    shift = shift - 8
  }
  Bytes::from_array(out)
}
