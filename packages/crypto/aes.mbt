///|
/// AES-128 block cipher, FIPS 197.
///
/// Only the encryption direction is implemented, because that is all AES-CCM
/// needs: the mode builds its MAC from the forward cipher and its keystream
/// from counter mode.  Keeping the inverse cipher out means there is no second
/// implementation to get subtly wrong.
///
/// The S-box is parsed from its published table rather than written as 256
/// byte literals; the octet multiplication is done bit by bit (`xtime`) instead
/// of with a lookup table, which makes the reduction polynomial visible in the
/// code.

///|
/// The AES substitution box (FIPS 197 section 5.1.1).
const AES_SBOX_HEX : String = "637c777bf26b6fc53001672bfed7ab76 ca82c97dfa5947f0add4a2af9ca472c0 b7fd9326363ff7cc34a5e5f171d83115 04c723c31896059a071280e2eb27b275 09832c1a1b6e5aa0523bd6b329e32f84 53d100ed20fcb15b6acbbe394a4c58cf d0efaafb434d338545f9027f503c9fa8 51a3408f929d38f5bcb6da2110fff3d2 cd0c13ec5f974417c4a77e3d645d1973 60814fdc222a908846eeb814de5e0bdb e0323a0a4906245cc2d3ac629195e479 e7c8376d8dd54ea96c56f4ea657aae08 ba78252e1ca6b4c6e8dd741f4bbd8b8a 703eb5664803f60e613557b986c11d9e e1f8981169d98e949b1e87e9ce5528df 8ca1890dbfe6426841992d0fb054bb16"

///|
/// Round constants for the key schedule (FIPS 197 section 5.2).
fn aes_rcon() -> Bytes {
  hex_bytes("01 02 04 08 10 20 40 80 1b 36")
}

///|
/// Multiply by x in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1.
fn xtime(b : Byte) -> Byte {
  let v = b.to_int()
  let shifted = (v << 1) & 0xFF
  if (v & 0x80) != 0 {
    (shifted ^ 0x1B).to_byte()
  } else {
    shifted.to_byte()
  }
}

///|
/// Multiplication in GF(2^8), used by MixColumns.
fn gmul(a : Byte, b : Byte) -> Byte {
  let mut result = 0
  let mut x = a.to_int()
  let mut y = b.to_int()
  for _ in 0..<8 {
    if (y & 1) != 0 {
      result = result ^ x
    }
    x = xtime(x.to_byte()).to_int() & 0xFF
    y = y >> 1
  }
  result.to_byte()
}

///|
/// An AES-128 key with its expanded schedule.
pub struct Aes128 {
  round_keys : Array[Byte]
  sbox : Array[Byte]
}

///|
/// Expand a 16 byte key into 11 round keys (FIPS 197 section 5.2).
pub fn Aes128::new(key : Bytes) -> Aes128 {
  let sbox_bytes = hex_bytes(AES_SBOX_HEX)
  let sbox : Array[Byte] = []
  for i in 0..<sbox_bytes.length().to_int() {
    sbox.push(sbox_bytes[i])
  }
  let rcon = aes_rcon()
  let w : Array[Byte] = []
  for i in 0..<16 {
    w.push(if i < key.length().to_int() { key[i] } else { b'\x00' })
  }
  let mut round = 0
  while w.length().to_int() < 176 {
    let base = w.length().to_int() - 4
    let t0 = w[base]
    let t1 = w[base + 1]
    let t2 = w[base + 2]
    let t3 = w[base + 3]
    if w.length().to_int() % 16 == 0 {
      // RotWord, SubWord, then xor the round constant into the first byte.
      let r = rcon[round]
      w.push(w[base - 12] ^ (sbox[t1.to_int()] ^ r))
      w.push(w[base - 11] ^ sbox[t2.to_int()])
      w.push(w[base - 10] ^ sbox[t3.to_int()])
      w.push(w[base - 9] ^ sbox[t0.to_int()])
      round = round + 1
    } else {
      w.push(w[base - 12] ^ t0)
      w.push(w[base - 11] ^ t1)
      w.push(w[base - 10] ^ t2)
      w.push(w[base - 9] ^ t3)
    }
  }
  { round_keys: w, sbox, }
}

///|
/// Add the round key to the state.
fn add_round_key(
  state : Array[Byte],
  key : Array[Byte],
  offset : Int32,
) -> Unit {
  for i in 0..<16 {
    state[i] = state[i] ^ key[offset + i]
  }
}

///|
/// Substitute every byte through the S-box.
fn sub_bytes(state : Array[Byte], sbox : Array[Byte]) -> Unit {
  for i in 0..<16 {
    state[i] = sbox[state[i].to_int()]
  }
}

///|
/// Rotate row `r` left by `r` positions.  The state is stored column-major, so
/// entry (row r, column c) lives at `4 * c + r`.
fn shift_rows(state : Array[Byte]) -> Unit {
  let copy : Array[Byte] = []
  for i in 0..<16 {
    copy.push(state[i])
  }
  for r in 1..<4 {
    for c in 0..<4 {
      state[4 * c + r] = copy[4 * ((c + r) % 4) + r]
    }
  }
}

///|
/// Mix each column with the fixed circulant matrix.
fn mix_columns(state : Array[Byte]) -> Unit {
  for c in 0..<4 {
    let i = 4 * c
    let a0 = state[i]
    let a1 = state[i + 1]
    let a2 = state[i + 2]
    let a3 = state[i + 3]
    state[i] = gmul(a0, b'\x02') ^ gmul(a1, b'\x03') ^ a2 ^ a3
    state[i + 1] = a0 ^ gmul(a1, b'\x02') ^ gmul(a2, b'\x03') ^ a3
    state[i + 2] = a0 ^ a1 ^ gmul(a2, b'\x02') ^ gmul(a3, b'\x03')
    state[i + 3] = gmul(a0, b'\x03') ^ a1 ^ a2 ^ gmul(a3, b'\x02')
  }
}

///|
/// Encrypt one 16 byte block.
pub fn Aes128::encrypt_block(self : Aes128, input : Bytes) -> Bytes {
  let state : Array[Byte] = []
  for i in 0..<16 {
    state.push(if i < input.length().to_int() { input[i] } else { b'\x00' })
  }
  add_round_key(state, self.round_keys, 0)
  for round in 1..<10 {
    sub_bytes(state, self.sbox)
    shift_rows(state)
    mix_columns(state)
    add_round_key(state, self.round_keys, round * 16)
  }
  sub_bytes(state, self.sbox)
  shift_rows(state)
  add_round_key(state, self.round_keys, 160)
  Bytes::from_array(state)
}
