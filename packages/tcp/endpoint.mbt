///|
/// Largest frame this adapter will buffer while waiting for the rest of it.
///
/// RFC 8323 section 3.2 allows a 32 bit length, so a peer may announce a 4 GiB
/// frame and make a naive decoder allocate it.  The CSM this endpoint sends
/// advertises `MAX_MESSAGE_SIZE`, and this constant is what enforces that
/// promise: a connection that announces more is aborted instead of buffered.
pub const MAX_FRAME : Int32 = 1048576

///|
/// Why an exchange carried over a TCP connection produced no response.
///
/// These are transport-level outcomes, not CoAP response codes: a `4.04` is a
/// perfectly good answer and arrives as `Ok`.  `Closed` and `PeerAbort` exist
/// because a reliable transport can fail in ways a datagram socket cannot — the
/// stream ends, or the peer sends `7.05 Abort` with a diagnostic.
pub(all) enum TcpError {
  /// Nothing arrived before the deadline.
  Timeout
  /// The peer closed the connection, or it was closed locally.
  Closed
  /// The peer sent `7.05 Abort`; the payload is its diagnostic text.
  PeerAbort(String)
  /// The peer broke RFC 8323, for example by sending a request before its CSM.
  Protocol(String)
  /// The request could not be encoded, which means it was built wrongly.
  Encoding(@wire.EncodeError)
  /// The response body could not be reassembled from its blocks.
  Blockwise(@blockwise.BlockError)
}

///|
/// Human-readable form for logs and for tests that compare messages.  Spelled
/// out per variant rather than delegating to `Show`, because only some of the
/// wrapped errors implement it.
pub fn TcpError::to_string(self : TcpError) -> String {
  match self {
    Timeout => "timeout"
    Closed => "connection closed"
    PeerAbort(reason) => "peer aborted: \{reason}"
    Protocol(reason) => "protocol violation: \{reason}"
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
