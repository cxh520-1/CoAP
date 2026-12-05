///|
/// Largest datagram this adapter reads in one call.  RFC 7252 section 4.6 asks
/// senders to stay within 1152 bytes so a message fits a single link-layer
/// frame; 1500 leaves room for a peer that ignores that advice without
/// allocating a buffer per message.
pub const MAX_DATAGRAM : Int32 = 1500

///|
/// Why an exchange driven through a socket adapter produced no response.
pub(all) enum EndpointError {
  /// Nothing usable arrived before the deadline, retransmissions included.
  Timeout
  /// The request could not be encoded, which means it was built wrongly.
  Encoding(@wire.EncodeError)
  /// The response body could not be reassembled from its blocks.
  Blockwise(@blockwise.BlockError)
}

///|
/// Human-readable form for logs and for tests that compare messages.  Spelled
/// out per variant rather than delegating to `Show`, because only some of the
/// wrapped errors implement it.
pub fn EndpointError::to_string(self : EndpointError) -> String {
  match self {
    Timeout => "timeout"
    Encoding(err) => "encode error: \{err}"
    Blockwise(err) =>
      match err {
        UnexpectedBlock(expected, got) =>
          "unexpected block: expected \{expected}, got \{got}"
        SzxTooSmall(szx, needed) =>
          "block size \{szx} too small, need \{needed}"
        PayloadTooLarge(size, limit) => "payload \{size} exceeds \{limit}"
        BertNotSupported => "BERT is not supported"
        BlockValueTooLong(value) => "block value \{value} does not fit"
        BlockNumberTooLarge(num) => "block number \{num} does not fit"
        RepresentationChanged => "representation changed between blocks"
      }
  }
}

///|
/// Decode one datagram, keeping malformed input out of the state machines.
/// A datagram that does not parse is dropped rather than turned into an error:
/// it can only come from a broken or hostile peer, and RFC 7252 section 4.2
/// says such a message is ignored when it is not confirmable.
pub fn decode_datagram(datagram : Bytes) -> @wire.Message? {
  match @wire.Message::decode(datagram) {
    Ok(message) => Some(message)
    Err(_) => None
  }
}

///|
/// Copy the first `length` bytes of a receive buffer into an owned `Bytes`.
///
/// Owner­ship matters here: the buffer is reused by the next receive, so a view
/// into it would be overwritten while the message it describes is still being
/// parsed or queued.
pub fn datagram_of(buffer : FixedArray[Byte], length : Int32) -> Bytes {
  Bytes::from_iter(buffer.iter().take(length))
}
