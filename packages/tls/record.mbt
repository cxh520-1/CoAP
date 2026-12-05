///|
/// Record protection for TLS 1.2 with the one cipher suite this package
/// supports, `TLS_PSK_WITH_AES_128_CCM_8` (RFC 6655).
///
/// An AEAD record is `nonce_explicit || ciphertext || tag`.  The nonce is the
/// four byte fixed IV from the key block followed by the eight explicit bytes,
/// and the additional data is `seq || type || version || plaintext length` --
/// every field the receiver can see, so that a record cannot be replayed under
/// another sequence number or relabelled as another content type.
///
/// The 64-bit sequence number is encoded as a two byte epoch followed by the
/// SSEQ counter.  TLS only ever uses epoch zero, while DTLS uses the epoch to
/// separate the handshake keys from the application keys, so one layout serves
/// both.

///|
/// `TLS_PSK_WITH_AES_128_CCM_8`, from RFC 6655.
pub const SUITE_PSK_AES_128_CCM_8 : Int32 = 0xC0A8

///|
/// AES-128 key length.
pub const KEY_LEN : Int32 = 16

///|
/// Fixed IV length for the CCM suites (four bytes of salt, then eight explicit
/// bytes, for a 12 byte nonce and L = 3).
pub const FIXED_IV_LEN : Int32 = 4

///|
/// Authentication tag length for the `_CCM_8` suites.
pub const TAG_LEN : Int32 = 8

///|
/// Total key block length: two write keys and two fixed IVs, no MAC keys
/// because CCM authenticates inside the cipher.
pub const KEY_BLOCK_LEN : Int32 = 2 * KEY_LEN + 2 * FIXED_IV_LEN

///|
/// Content types (RFC 5246 section 6.2.1).
pub const RECORD_CHANGE_CIPHER_SPEC : Int32 = 20

///|
pub const RECORD_ALERT : Int32 = 21

///|
pub const RECORD_HANDSHAKE : Int32 = 22

///|
pub const RECORD_APPLICATION : Int32 = 23

///|
/// The legacy version field used inside TLS 1.2 records.
pub const VERSION_TLS_1_2 : Int32 = 0x0303

///|
/// Version field of a DTLS 1.2 record.
pub const VERSION_DTLS_1_2 : Int32 = 0xFEFD

///|
/// Version field of a DTLS 1.0 record, the value RFC 6347 has peers put in the
/// first ClientHello so that a 1.0-only server can still read it.
pub const VERSION_DTLS_1_0 : Int32 = 0xFEFF

///|
/// The four traffic secrets, split out of the key block in wire order.
priv struct RecordKeys {
  client_key : Bytes
  server_key : Bytes
  client_iv : Bytes
  server_iv : Bytes
}

///|
/// Split a key block into the four fields, in the order RFC 5246 section 6.3
/// writes them.
fn RecordKeys::from_key_block(block : Bytes) -> RecordKeys {
  {
    client_key: slice(block, 0, KEY_LEN),
    server_key: slice(block, KEY_LEN, 2 * KEY_LEN),
    client_iv: slice(block, 2 * KEY_LEN, 2 * KEY_LEN + FIXED_IV_LEN),
    server_iv: slice(
      block,
      2 * KEY_LEN + FIXED_IV_LEN,
      2 * KEY_LEN + 2 * FIXED_IV_LEN,
    ),
  }
}

///|
/// One direction's write key and fixed IV.
priv struct AeadKey {
  key : Bytes
  iv : Bytes
}

///|
/// A write key built from a key and its four byte salt.
fn AeadKey::new(key : Bytes, iv : Bytes) -> AeadKey {
  { key, iv, }
}

///|
/// The additional data of a record: `seq || type || version || length`.
fn additional_data(
  epoch : Int32,
  seq : Int64,
  typ : Int32,
  version : Int32,
  plain_len : Int32,
) -> Bytes {
  concat([
    seq_bytes(epoch, seq),
    Bytes::from_array([(typ & 0xFF).to_byte()]),
    be16(version),
    be16(plain_len),
  ])
}

///|
/// Encrypt and authenticate one record body, returning
/// `nonce_explicit || ciphertext || tag`.
fn AeadKey::protect(
  self : AeadKey,
  epoch : Int32,
  seq : Int64,
  typ : Int32,
  version : Int32,
  plaintext : Bytes,
) -> Bytes {
  let explicit = seq_bytes(epoch, seq)
  let nonce = @crypto.cat(self.iv, explicit)
  let aad = additional_data(epoch, seq, typ, version, plaintext.length())
  let ciphertext = @crypto.ccm_seal(self.key, nonce, aad, plaintext, TAG_LEN)
  @crypto.cat(explicit, ciphertext)
}

///|
/// Decrypt and verify one record body.
///
/// The explicit part must equal the sequence number the record arrived under:
/// RFC 6655 section 3 requires the receiver to check it, and without the check
/// a replayed record with a rewritten explicit field would be rejected by the
/// tag anyway but with a less useful diagnosis.
fn AeadKey::open(
  self : AeadKey,
  epoch : Int32,
  seq : Int64,
  typ : Int32,
  version : Int32,
  body : Bytes,
) -> Bytes? {
  let plain_len = body.length() - 8 - TAG_LEN
  if plain_len < 0 {
    return None
  }
  let explicit = slice(body, 0, 8)
  if explicit != seq_bytes(epoch, seq) {
    return None
  }
  let nonce = @crypto.cat(self.iv, explicit)
  let aad = additional_data(epoch, seq, typ, version, plain_len)
  @crypto.ccm_open(self.key, nonce, aad, slice(body, 8, body.length()), TAG_LEN)
}

///|
/// The five byte TLS record header: type, version, length.
fn tls_record(typ : Int32, version : Int32, payload : Bytes) -> Bytes {
  concat([
    Bytes::from_array([(typ & 0xFF).to_byte()]),
    be16(version),
    be16(payload.length()),
    payload,
  ])
}
