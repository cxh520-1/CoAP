///|
/// The security context of one endpoint, RFC 8613 section 3.2.
///
/// Both directions live in the same object: a client and a server that share a
/// master secret end up with mirrored contexts, where one side's sender key is
/// the other side's recipient key.  That mirroring is why the identifier is part
/// of the key derivation and not just an addressing detail.
///
/// The context holds one mutable value, the sender sequence number.  Everything
/// else is derived once at construction, which makes a context cheap to share
/// and hard to corrupt by accident.
pub struct SecurityContext {
  sender_id : Bytes
  recipient_id : Bytes
  id_context : Bytes
  sender_key : Bytes
  recipient_key : Bytes
  common_iv : Bytes
  mut sender_seq : Int32
}

///|
/// The `info` structure of the HKDF for one derived value (RFC 8613 section
/// 3.2.1):
///
/// ```text
/// info = [ id, id_context / null, alg_aead, type, L ]
/// ```
///
/// `id` is the identifier of the endpoint the key belongs to, and the common IV
/// is derived with an empty one because it is shared by both directions.  The
/// label is capitalised exactly as the specification prints it: `"Key"` and
/// `"IV"`.  A lower case label derives plausible looking but incompatible keys.
fn derivation_info(
  id : Bytes,
  id_context : Bytes,
  type_ : String,
  length : Int32,
) -> Bytes {
  let context = if id_context.length().to_int() == 0 {
    cbor_null()
  } else {
    cbor_bytes(id_context)
  }
  let prefix = @crypto.cat(
    @crypto.cat(@crypto.cat(cbor_array(5), cbor_bytes(id)), context),
    cbor_uint(10),
  )
  @crypto.cat(prefix, @crypto.cat(cbor_text(type_), cbor_uint(length)))
}

///|
/// Build a context from the master secret and salt.  `id_context` must be empty
/// unless the deployment uses key separation between groups of devices.
pub fn SecurityContext::new(
  master_secret : Bytes,
  master_salt : Bytes,
  sender_id : Bytes,
  recipient_id : Bytes,
  id_context : Bytes,
) -> SecurityContext {
  let sender_key = @crypto.hkdf(
    master_salt,
    master_secret,
    derivation_info(sender_id, id_context, "Key", 16),
    16,
  )
  let recipient_key = @crypto.hkdf(
    master_salt,
    master_secret,
    derivation_info(recipient_id, id_context, "Key", 16),
    16,
  )
  let common_iv = @crypto.hkdf(
    master_salt,
    master_secret,
    derivation_info(b"", id_context, "IV", 13),
    13,
  )
  {
    sender_id,
    recipient_id,
    id_context,
    sender_key,
    recipient_key,
    common_iv,
    sender_seq: 0,
  }
}

///|
/// The derived sender key.  Exposed for the test vectors, which print it.
pub fn SecurityContext::sender_key(self : SecurityContext) -> Bytes {
  self.sender_key
}

///|
/// The derived recipient key.
pub fn SecurityContext::recipient_key(self : SecurityContext) -> Bytes {
  self.recipient_key
}

///|
/// The common IV shared by both directions.
pub fn SecurityContext::common_iv(self : SecurityContext) -> Bytes {
  self.common_iv
}

///|
/// The next value the sender sequence number will take.
pub fn SecurityContext::sender_sequence(self : SecurityContext) -> Int32 {
  self.sender_seq
}

///|
/// Set the sender sequence number, for tests that reproduce a published vector.
/// A real deployment only moves forward, and `next_piv` is the only way to do
/// that.
pub fn SecurityContext::set_sender_sequence(
  self : SecurityContext,
  value : Int32,
) -> Unit {
  self.sender_seq = value
}

///|
/// Encode an integer as the shortest big-endian byte string, at least one byte
/// and at most `max` bytes.
pub fn uint_bytes(value : Int32, max : Int32) -> Bytes {
  // Build little-endian first: shifting a 32 bit `Int` by 32 or more is not
  // defined, so the count has to stay below the word size.
  let little : Array[Byte] = []
  let mut rest = value
  if rest <= 0 {
    little.push(b'\x00')
  } else {
    while rest > 0 {
      little.push((rest & 0xFF).to_byte())
      rest = rest >> 8
    }
  }
  let count = if little.length().to_int() > max {
    max
  } else {
    little.length().to_int()
  }
  let out : Array[Byte] = []
  for i in 0..<count {
    out.push(little[count - 1 - i])
  }
  Bytes::from_array(out)
}

///|
/// The integer value of a Partial IV.
pub fn piv_value(piv : Bytes) -> Int32 {
  let mut value = 0
  for i in 0..<piv.length().to_int() {
    value = (value << 8) | piv[i].to_int()
  }
  value
}

///|
/// Take the next Partial IV and advance the sequence number.
pub fn SecurityContext::next_piv(self : SecurityContext) -> Bytes {
  let value = self.sender_seq
  self.sender_seq = self.sender_seq + 1
  uint_bytes(value, 5)
}

///|
/// The AEAD nonce, RFC 8613 section 5.2:
///
/// ```text
/// | S | padding | ID_PIV | padding | PIV |  XOR  Common IV
/// ```
///
/// `S` is the length of the padded identifier, the identifier is right-aligned
/// in the next `len - 6` bytes and the Partial IV is right-aligned in the last
/// five.  Getting the alignment backwards still produces a valid nonce, so the
/// only way to catch it is the published vectors.
pub fn aead_nonce(common_iv : Bytes, id : Bytes, piv : Bytes) -> Bytes {
  let n = common_iv.length().to_int()
  let pad : Array[Byte] = []
  for _ in 0..<n {
    pad.push(b'\x00')
  }
  let id_len = id.length().to_int()
  pad[0] = id_len.to_byte()
  // The identifier field is the n - 6 bytes between the length byte and the
  // five byte Partial IV field, and the identifier is right-aligned in it.
  let id_start = n - 5 - id_len
  for i in 0..<id_len {
    pad[id_start + i] = id[i]
  }
  let piv_len = piv.length().to_int()
  for i in 0..<piv_len {
    pad[n - piv_len + i] = piv[i]
  }
  @crypto.xor(common_iv, Bytes::from_array(pad))
}

///|
/// The nonce this endpoint uses when it sends with `piv`.
pub fn SecurityContext::sender_nonce(
  self : SecurityContext,
  piv : Bytes,
) -> Bytes {
  aead_nonce(self.common_iv, self.sender_id, piv)
}

///|
/// The nonce the peer used when it sent with `piv`.
pub fn SecurityContext::recipient_nonce(
  self : SecurityContext,
  piv : Bytes,
) -> Bytes {
  aead_nonce(self.common_iv, self.recipient_id, piv)
}
