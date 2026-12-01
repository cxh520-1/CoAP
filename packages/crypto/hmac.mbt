///|
/// HMAC-SHA-256 (RFC 2104, FIPS 198-1) and HKDF-SHA-256 (RFC 5869).
///
/// OSCORE derives every key it uses through HKDF, so these two functions are
/// the root of the whole security context: if the extract or expand step is
/// off by one byte of `info`, every derived key is wrong but still looks like
/// random bytes.  The test vectors below are the only way to notice.

///|
/// HMAC block size for SHA-256.
const HMAC_BLOCK : Int32 = 64

///|
/// HMAC-SHA-256 of `message` under `key`.
pub fn hmac_sha256(key : Bytes, message : Bytes) -> Bytes {
  let block = if key.length().to_int() > HMAC_BLOCK { sha256(key) } else { key }
  let pad = repeat(b'\x00', HMAC_BLOCK - block.length().to_int())
  let padded = cat(block, pad)
  let inner_pad = repeat(b'\x36', HMAC_BLOCK)
  let outer_pad = repeat(b'\x5C', HMAC_BLOCK)
  let inner = Sha256::new()
  inner.update(xor(padded, inner_pad))
  inner.update(message)
  let digest = inner.finish()
  let outer = Sha256::new()
  outer.update(xor(padded, outer_pad))
  outer.update(digest)
  outer.finish()
}

///|
/// HKDF-Extract: condense the input keying material into a 32 byte
/// pseudorandom key.  An absent salt is encoded as 32 zero bytes, which is what
/// RFC 5869 section 2.2 prescribes.
pub fn hkdf_extract(salt : Bytes, ikm : Bytes) -> Bytes {
  let real_salt = if salt.length().to_int() == 0 {
    repeat(b'\x00', 32)
  } else {
    salt
  }
  hmac_sha256(real_salt, ikm)
}

///|
/// HKDF-Expand: stretch the pseudorandom key into `length` bytes, each block
/// bound to the previous one so that the output cannot be truncated and reused.
pub fn hkdf_expand(prk : Bytes, info : Bytes, length : Int32) -> Bytes {
  let out : Array[Byte] = []
  let mut previous : Bytes = b""
  let mut counter = 1
  while out.length().to_int() < length {
    // T(i) = HMAC(prk, T(i-1) || info || i)
    previous = hmac_sha256(
      prk,
      cat(cat(previous, info), Bytes::from_array([counter.to_byte()])),
    )
    for i in 0..<previous.length().to_int() {
      out.push(previous[i])
    }
    counter = counter + 1
  }
  let sized : Array[Byte] = []
  for i in 0..<length {
    sized.push(out[i])
  }
  Bytes::from_array(sized)
}

///|
/// Extract then expand, the two steps HKDF is normally used as.
pub fn hkdf(salt : Bytes, ikm : Bytes, info : Bytes, length : Int32) -> Bytes {
  hkdf_expand(hkdf_extract(salt, ikm), info, length)
}
