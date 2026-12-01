///|
/// Failures reported by the wire codec.  Every variant records the offending
/// value or offset so that a caller can log it or answer with `4.00 Bad
/// Request` without guessing what went wrong.
pub(all) enum DecodeError {
  /// The buffer ended before the field at `offset` was complete.
  Truncated(Int32)
  /// The two version bits were not `01` (RFC 7252 section 3).
  BadVersion(Int32)
  /// Token length `9..15` is reserved (RFC 7252 section 3).
  BadTokenLength(Int32)
  /// An option used the reserved nibble value 15 for delta or length.
  ReservedNibble(Int32)
  /// An empty message (code `0.00`) carried a token, options or payload.
  EmptyMessageWithBody
  /// A payload marker was followed by zero payload bytes.
  EmptyPayload(Int32)
  /// A length field announced a frame larger than this implementation accepts.
  LengthTooLarge(Int32)
}

///|
pub impl Show for DecodeError with fn to_string(self) {
  match self {
    Truncated(off) => "truncated message at offset \{off}"
    BadVersion(v) => "unsupported CoAP version \{v}"
    BadTokenLength(n) => "reserved token length \{n}"
    ReservedNibble(off) => "reserved option nibble at offset \{off}"
    EmptyMessageWithBody =>
      "empty message must not carry token, options or payload"
    EmptyPayload(off) =>
      "payload marker at offset \{off} is not followed by payload"
    LengthTooLarge(len) =>
      "announced length \{len} is larger than the 16 MiB limit"
  }
}
