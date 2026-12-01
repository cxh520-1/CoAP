///|
/// SHA-256, FIPS 180-4.
///
/// The chaining values and the message schedule are kept in `UInt` so that
/// addition wraps modulo 2^32 the way the specification requires.  Every
/// rotation is written in terms of `>>` on `UInt`: MoonBit's shift on `Int` is
/// arithmetic, and a single sign-extending shift silently produces a plausible
/// but wrong digest.
///
/// The round constants are parsed from their published hexadecimal form instead
/// of being written as literals, because half of them do not fit in a signed
/// 32 bit literal and a hex literal followed by a `.` is read as a float.
///
/// The byte counter is an `Int`, so one instance hashes at most 2^32 - 1 bytes.
/// That is far beyond any CoAP message and keeps the length field exact without
/// a 64 bit counter.
pub struct Sha256 {
  k : Array[UInt32]
  state : Array[UInt32]
  block : Array[Byte]
  mut filled : Int32
  mut total_bytes : Int32
}

///|
/// The first 32 bits of the fractional parts of the cube roots of the first 64
/// primes (FIPS 180-4 section 4.2.2), laid out as published.
const SHA256_K_HEX : String = "428a2f98 71374491 b5c0fbcf e9b5dba5 3956c25b 59f111f1 923f82a4 ab1c5ed5 d807aa98 12835b01 243185be 550c7dc3 72be5d74 80deb1fe 9bdc06a7 c19bf174 e49b69c1 efbe4786 0fc19dc6 240ca1cc 2de92c6f 4a7484aa 5cb0a9dc 76f988da 983e5152 a831c66d b00327c8 bf597fc7 c6e00bf3 d5a79147 06ca6351 14292967 27b70a85 2e1b2138 4d2c6dfc 53380d13 650a7354 766a0abb 81c2c92e 92722c85 a2bfe8a1 a81a664b c24b8b70 c76c51a3 d192e819 d6990624 f40e3585 106aa070 19a4c116 1e376c08 2748774c 34b0bcb5 391c0cb3 4ed8aa4a 5b9cca4f 682e6ff3 748f82ee 78a5636f 84c87814 8cc70208 90befffa a4506ceb bef9a3f7 c67178f2"

///|
/// The initial hash value: first 32 bits of the fractional parts of the square
/// roots of the first eight primes (FIPS 180-4 section 5.3.3).
const SHA256_IV_HEX : String = "6a09e667 bb67ae85 3c6ef372 a54ff53a 510e527f 9b05688c 1f83d9ab 5be0cd19"

///|
/// Value of a hexadecimal digit, or 0 for anything else.  The inputs are
/// compile time constants, so this does not try to report errors.
fn hex_digit(c : Byte) -> UInt32 {
  let v = c.to_int()
  if v >= 0x30 && v <= 0x39 {
    (v - 0x30).reinterpret_as_uint()
  } else if v >= 0x61 && v <= 0x66 {
    (v - 0x61 + 10).reinterpret_as_uint()
  } else {
    (0 : UInt32)
  }
}

///|
/// Parse space separated eight digit groups into 32 bit words.
fn parse_words(hex : String) -> Array[UInt32] {
  let src = @utf8.encode(hex)
  let out : Array[UInt32] = []
  let mut acc : UInt32 = (0 : UInt32)
  let mut digits = 0
  for i in 0..<src.length().to_int() {
    let c = src[i]
    if c == b' ' {
      continue
    }
    acc = (acc << 4) | hex_digit(c)
    digits = digits + 1
    if digits == 8 {
      out.push(acc)
      acc = (0 : UInt32)
      digits = 0
    }
  }
  out
}

///|
/// Rotate right by `n` bits, built from an unsigned shift and an unsigned left
/// shift so that no sign bit is dragged in.
fn rotr32(x : UInt32, n : Int32) -> UInt32 {
  (x >> n) | (x << (32 - n))
}

///|
/// Unsigned value of one byte.
fn u8(b : Byte) -> UInt32 {
  b.to_int().reinterpret_as_uint()
}

///|
/// A fresh hasher, positioned at the start of a new message.
pub fn Sha256::new() -> Sha256 {
  let block : Array[Byte] = []
  for _ in 0..<64 {
    block.push(b'\x00')
  }
  {
    k: parse_words(SHA256_K_HEX),
    state: parse_words(SHA256_IV_HEX),
    block,
    filled: 0,
    total_bytes: 0,
  }
}

///|
/// Feed more bytes into the message.
pub fn Sha256::update(self : Sha256, data : Bytes) -> Unit {
  for i in 0..<data.length().to_int() {
    self.block[self.filled] = data[i]
    self.filled = self.filled + 1
    if self.filled == 64 {
      sha256_compress(self.state, self.block, self.k)
      self.filled = 0
    }
  }
  self.total_bytes = self.total_bytes + data.length().to_int()
}

///|
/// Pad the message and return the 32 byte digest.  The hasher must not be used
/// again afterwards: the padding already consumed the trailer.
pub fn Sha256::finish(self : Sha256) -> Bytes {
  // Bit length as two 32 bit halves.  `total_bytes < 2^32`, so shifting the low
  // half left by three after masking 29 bits cannot overflow.
  let low = (self.total_bytes & 0x1FFFFFFF).reinterpret_as_uint() << 3
  let high = (self.total_bytes >> 29).reinterpret_as_uint()
  self.block[self.filled] = b'\x80'
  self.filled = self.filled + 1
  if self.filled > 56 {
    while self.filled < 64 {
      self.block[self.filled] = b'\x00'
      self.filled = self.filled + 1
    }
    sha256_compress(self.state, self.block, self.k)
    self.filled = 0
  }
  while self.filled < 56 {
    self.block[self.filled] = b'\x00'
    self.filled = self.filled + 1
  }
  let hi = high.reinterpret_as_int()
  let lo = low.reinterpret_as_int()
  for i in 0..<4 {
    let shift = 24 - 8 * i
    self.block[56 + i] = ((hi >> shift) & 0xFF).to_byte()
    self.block[60 + i] = ((lo >> shift) & 0xFF).to_byte()
  }
  sha256_compress(self.state, self.block, self.k)
  let out : Array[Byte] = []
  for i in 0..<8 {
    let word = self.state[i].reinterpret_as_int()
    for j in 0..<4 {
      let shift = 24 - 8 * j
      out.push(((word >> shift) & 0xFF).to_byte())
    }
  }
  Bytes::from_array(out)
}

///|
/// One-shot digest of `data`.
pub fn sha256(data : Bytes) -> Bytes {
  let h = Sha256::new()
  h.update(data)
  h.finish()
}

///|
/// Process one 64 byte block in place.
fn sha256_compress(
  state : Array[UInt32],
  block : Array[Byte],
  k : Array[UInt32],
) -> Unit {
  let w : Array[UInt32] = Array::make(64, (0 : UInt32))
  for i in 0..<16 {
    let base = 4 * i
    w[i] = (u8(block[base]) << 24) |
      (u8(block[base + 1]) << 16) |
      (u8(block[base + 2]) << 8) |
      u8(block[base + 3])
  }
  for i in 16..<64 {
    let x = w[i - 15]
    let y = w[i - 2]
    let s0 = rotr32(x, 7) ^ rotr32(x, 18) ^ (x >> 3)
    let s1 = rotr32(y, 17) ^ rotr32(y, 19) ^ (y >> 10)
    w[i] = w[i - 16] + s0 + w[i - 7] + s1
  }
  let mut a = state[0]
  let mut b = state[1]
  let mut c = state[2]
  let mut d = state[3]
  let mut e = state[4]
  let mut f = state[5]
  let mut g = state[6]
  let mut h = state[7]
  for i in 0..<64 {
    let s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)
    let ch = (e & f) ^ (e.lnot() & g)
    let t1 = h + s1 + ch + k[i] + w[i]
    let s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)
    let maj = (a & b) ^ (a & c) ^ (b & c)
    let t2 = s0 + maj
    h = g
    g = f
    f = e
    e = d + t1
    d = c
    c = b
    b = a
    a = t1 + t2
  }
  state[0] = state[0] + a
  state[1] = state[1] + b
  state[2] = state[2] + c
  state[3] = state[3] + d
  state[4] = state[4] + e
  state[5] = state[5] + f
  state[6] = state[6] + g
  state[7] = state[7] + h
}
