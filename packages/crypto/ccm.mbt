///|
/// AES-CCM, NIST SP 800-38C.
///
/// CCM is counter mode for confidentiality wrapped around CBC-MAC for
/// authenticity: the same key runs both directions of the cipher, and the tag
/// is masked with the first keystream block.  OSCORE fixes the parameters at
/// AES-CCM-16-64-128, that is a 16 byte block, an 8 byte tag and a 128 bit key,
/// so the nonce is 13 bytes and the length field is 2 bytes.
///
/// The two encoding steps that are easy to get wrong are the flags byte of `B0`
/// and the way the associated data length is prefixed.  Both are written out
/// below with the exact bit layout.

///|
/// Encode a length as `bytes` big-endian bytes.
fn encode_len(value : Int32, bytes : Int32) -> Bytes {
  let out : Array[Byte] = []
  for i in 0..<bytes {
    let shift = 8 * (bytes - 1 - i)
    out.push(((value >> shift) & 0xFF).to_byte())
  }
  Bytes::from_array(out)
}

///|
/// The CBC-MAC input prefix for the associated data: its length as two bytes
/// when it is shorter than 0xFF00, otherwise the 0xFF 0xFE escape followed by
/// four length bytes (SP 800-38C appendix A).
fn aad_prefix(aad : Bytes) -> Bytes {
  let n = aad.length().to_int()
  if n == 0 {
    return b""
  }
  if n < 0xFF00 {
    cat(encode_len(n, 2), aad)
  } else {
    cat(cat(hex_bytes("fffe"), encode_len(n, 4)), aad)
  }
}

///|
/// Zero pad a byte string up to a multiple of the block size.
fn pad_to_block(data : Bytes) -> Bytes {
  let n = data.length().to_int()
  let missing = (16 - n % 16) % 16
  if missing == 0 {
    data
  } else {
    cat(data, repeat(b'\x00', missing))
  }
}

///|
/// The first CBC-MAC block, which carries the flags, the nonce and the message
/// length:
///
/// ```text
/// flags = 64 * (aad present) + 8 * ((tag_len - 2) / 2) + (L - 1)
/// B0    = flags || nonce || message length in L bytes
/// ```
fn b0_block(
  nonce : Bytes,
  tag_len : Int32,
  message_len : Int32,
  has_aad : Bool,
) -> Bytes {
  let l = 15 - nonce.length().to_int()
  let a = if has_aad { 0x40 } else { 0x00 }
  let m = ((tag_len - 2) / 2) << 3
  let flags = (a + m + (l - 1)).to_byte()
  cat(cat(Bytes::from_array([flags]), nonce), encode_len(message_len, l))
}

///|
/// CBC-MAC over the padded blocks, returning the first `tag_len` bytes.
fn cbc_mac(cipher : Aes128, blocks : Bytes, tag_len : Int32) -> Bytes {
  let mut x = repeat(b'\x00', 16)
  let n = blocks.length().to_int()
  let mut i = 0
  while i < n {
    x = cipher.encrypt_block(xor(x, cut(blocks, i, i + 16)))
    i = i + 16
  }
  cut(x, 0, tag_len)
}

///|
/// Counter block `A_i`: flags with L - 1 in the low three bits, the nonce, then
/// the block index in L bytes.
fn counter_block(nonce : Bytes, index : Int32) -> Bytes {
  let l = 15 - nonce.length().to_int()
  cat(
    cat(Bytes::from_array([((l - 1) & 0xFF).to_byte()]), nonce),
    encode_len(index, l),
  )
}

///|
/// Encrypt and authenticate `plaintext`, returning ciphertext followed by the
/// tag.  `nonce` must be 13 bytes for the OSCORE parameter set and `tag_len`
/// must be even and in 4..16.
pub fn ccm_seal(
  key : Bytes,
  nonce : Bytes,
  aad : Bytes,
  plaintext : Bytes,
  tag_len : Int32,
) -> Bytes {
  let cipher = Aes128::new(key)
  let plain_len = plaintext.length().to_int()
  let mac_input = cat(
    cat(
      cat(
        b0_block(nonce, tag_len, plain_len, aad.length().to_int() > 0),
        pad_to_block(aad_prefix(aad)),
      ),
      pad_to_block(plaintext),
    ),
    b"",
  )
  let mac = cbc_mac(cipher, mac_input, tag_len)
  let s0 = cipher.encrypt_block(counter_block(nonce, 0))
  let tag = xor(cut(s0, 0, tag_len), mac)
  let body : Array[Byte] = []
  let mut offset = 0
  let mut index = 1
  while offset < plain_len {
    let stream = cipher.encrypt_block(counter_block(nonce, index))
    let chunk_len = if plain_len - offset < 16 {
      plain_len - offset
    } else {
      16
    }
    for j in 0..<chunk_len {
      body.push(plaintext[offset + j] ^ stream[j])
    }
    offset = offset + chunk_len
    index = index + 1
  }
  cat(cat(Bytes::from_array(body), tag), b"")
}

///|
/// Verify and decrypt `ciphertext_with_tag`.  Returns `None` when the tag does
/// not match, which is the only answer a caller needs: authenticating and
/// decrypting are one operation, never two.
pub fn ccm_open(
  key : Bytes,
  nonce : Bytes,
  aad : Bytes,
  ciphertext_with_tag : Bytes,
  tag_len : Int32,
) -> Bytes? {
  let total = ciphertext_with_tag.length().to_int()
  if total < tag_len {
    return None
  }
  let body_len = total - tag_len
  let body = cut(ciphertext_with_tag, 0, body_len)
  let tag = cut(ciphertext_with_tag, body_len, total)
  let cipher = Aes128::new(key)
  let plain : Array[Byte] = []
  let mut offset = 0
  let mut index = 1
  while offset < body_len {
    let stream = cipher.encrypt_block(counter_block(nonce, index))
    let chunk_len = if body_len - offset < 16 { body_len - offset } else { 16 }
    for j in 0..<chunk_len {
      plain.push(body[offset + j] ^ stream[j])
    }
    offset = offset + chunk_len
    index = index + 1
  }
  let plaintext = Bytes::from_array(plain)
  let mac_input = cat(
    cat(
      cat(
        b0_block(nonce, tag_len, body_len, aad.length().to_int() > 0),
        pad_to_block(aad_prefix(aad)),
      ),
      pad_to_block(plaintext),
    ),
    b"",
  )
  let mac = cbc_mac(cipher, mac_input, tag_len)
  let s0 = cipher.encrypt_block(counter_block(nonce, 0))
  let expected = xor(cut(s0, 0, tag_len), mac)
  if same(expected, tag) {
    Some(plaintext)
  } else {
    None
  }
}
