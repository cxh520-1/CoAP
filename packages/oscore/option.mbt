///|
/// The OSCORE option (number 9), RFC 8613 section 6.1.
///
/// Layout of the option value:
///
/// ```text
/// |0 0 0|h|k| n |  Partial IV (n bytes)  | s | kid context | kid |
/// ```
///
/// The three low bits are the length of the Partial IV, `k` says that a `kid`
/// follows and `h` says that a `kid context` with a one byte length prefix
/// follows.
///
/// The `k` flag is not implied by the presence of bytes: a request sets it with
/// a zero length identifier (appendix C.4), while a notification clears it
/// (appendix C.8).  Both are legal, so the distinction is carried explicitly
/// rather than inferred while encoding.
pub struct OscoreOption {
  piv : Bytes
  kid : Bytes
  kid_context : Bytes
  names_sender : Bool
}

///|
/// An option without a Partial IV and without an identifier, which is what a
/// response that reuses the request nonce carries.
pub fn OscoreOption::empty() -> OscoreOption {
  { piv: b"", kid: b"", kid_context: b"", names_sender: false, }
}

///|
/// An option naming the sender.  Requests use this even when the identifier is
/// empty: the flag is what tells the server which context to try.
pub fn OscoreOption::new(piv : Bytes, kid : Bytes) -> OscoreOption {
  { piv, kid, kid_context: b"", names_sender: true, }
}

///|
/// An option carrying only a Partial IV.
///
/// A notification does not repeat the sender identifier: the receiver pinned it
/// when the observation was registered, so `k` stays clear and the option is one
/// byte shorter (RFC 8613 appendix C.8).
pub fn OscoreOption::with_piv(piv : Bytes) -> OscoreOption {
  { piv, kid: b"", kid_context: b"", names_sender: false, }
}

///|
/// The Partial IV, empty when the message does not mint one.
pub fn OscoreOption::piv(self : OscoreOption) -> Bytes {
  self.piv
}

///|
/// The sender identifier, empty when absent.
pub fn OscoreOption::kid(self : OscoreOption) -> Bytes {
  self.kid
}

///|
/// Encode to the option value.
pub fn OscoreOption::encode(self : OscoreOption) -> Bytes {
  let n = self.piv.length().to_int()
  let kid_len = self.kid.length().to_int()
  let context_len = self.kid_context.length().to_int()
  if n == 0 && !self.names_sender && context_len == 0 {
    return b""
  }
  let mut flags = n
  if context_len > 0 {
    flags = flags + 0x10
  }
  if self.names_sender || kid_len > 0 {
    flags = flags + 0x08
  }
  let out = @crypto.cat(Bytes::from_array([flags.to_byte()]), self.piv)
  let with_context = if context_len > 0 {
    @crypto.cat(
      @crypto.cat(out, Bytes::from_array([context_len.to_byte()])),
      self.kid_context,
    )
  } else {
    out
  }
  @crypto.cat(with_context, self.kid)
}

///|
/// Decode an option value.  `None` means the value is malformed: reserved bits
/// set, a Partial IV length of 6 or 7, or a length prefix that runs past the end
/// of the value.  All three are fatal for the message (RFC 8613 section 8.2).
pub fn OscoreOption::decode(value : Bytes) -> OscoreOption? {
  let n = value.length().to_int()
  if n == 0 {
    return Some(OscoreOption::empty())
  }
  let flags = value[0].to_int()
  if (flags & 0xE0) != 0 {
    // Reserved bits must be zero.
    return None
  }
  let piv_len = flags & 0x07
  if piv_len > 5 {
    // 6 and 7 are reserved: a Partial IV is at most five bytes.
    return None
  }
  let has_kid = (flags & 0x08) != 0
  let has_context = (flags & 0x10) != 0
  let mut offset = 1
  if offset + piv_len > n {
    return None
  }
  let piv = @crypto.cut(value, offset, offset + piv_len)
  offset = offset + piv_len
  let mut context : Bytes = b""
  if has_context {
    if offset >= n {
      return None
    }
    let context_len = value[offset].to_int()
    offset = offset + 1
    if offset + context_len > n {
      return None
    }
    context = @crypto.cut(value, offset, offset + context_len)
    offset = offset + context_len
  }
  let kid = if has_kid { @crypto.cut(value, offset, n) } else { b"" }
  Some({ piv, kid, kid_context: context, names_sender: has_kid, })
}
