///|
/// CoAP over TCP framing, RFC 8323 section 3.2.
///
/// The datagram header (version, type, message id) is gone; in its place is a
/// length field, and the length counts the bytes from the first byte of the
/// options field to the end of the payload.  The payload marker is still used,
/// so a frame body can be handed to the datagram option codec unchanged.
///
/// ```text
/// +---------+---------+------+-------+---------+---------+
/// | Len |TKL|  ext    | Code | Token | Options | 0xFF... |
/// +---------+---------+------+-------+---------+---------+
/// ```
pub const LENGTH_EXT_8 : Int32 = 13

///|
pub const LENGTH_EXT_16 : Int32 = 269

///|
pub const LENGTH_EXT_32 : Int32 = 65805

///|
/// CSM option numbers (RFC 8323 section 5.3).  Signalling options live in their
/// own number space, they are not CoAP request options.
pub const CSM_MAX_MESSAGE_SIZE : Int32 = 2

///|
pub const CSM_BLOCK_WISE_TRANSFER : Int32 = 4

///|
/// The default Max-Message-Size, 1152 bytes, inherited from RFC 7252 section
/// 4.6.
pub const DEFAULT_MAX_MESSAGE_SIZE : Int32 = 1152

///|
/// Encode one message as a CoAP-over-TCP frame.
pub fn frame(msg : @wire.Message) -> Bytes {
  let out : Array[Byte] = []
  let token = msg.token()
  let tkl = token.length().to_int()
  // Options and payload, exactly as the datagram codec writes them.
  let tail : Array[Byte] = []
  let mut last = 0
  for opt in @wire.sort_options(msg.options()) {
    @wire.encode_option(tail, last, opt)
    last = opt.number()
  }
  if msg.payload().length() > 0 {
    tail.push(b'\xff')
    for i in 0..<msg.payload().length().to_int() {
      tail.push(msg.payload()[i])
    }
  }
  let length = tail.length().to_int()
  let (nibble, ext_len, ext_value) = if length < LENGTH_EXT_8 {
    (length, 0, 0)
  } else if length < LENGTH_EXT_16 {
    (13, 1, length - LENGTH_EXT_8)
  } else if length < LENGTH_EXT_32 {
    (14, 2, length - LENGTH_EXT_16)
  } else {
    (15, 4, length - LENGTH_EXT_32)
  }
  out.push(@wire.int_byte((nibble << 4) | tkl))
  if ext_len >= 1 {
    out.push(@wire.int_byte(ext_value >> (8 * (ext_len - 1))))
  }
  if ext_len >= 2 {
    out.push(@wire.int_byte(ext_value >> (8 * (ext_len - 2))))
  }
  if ext_len >= 3 {
    out.push(@wire.int_byte(ext_value >> 8))
  }
  if ext_len >= 4 {
    out.push(@wire.int_byte(ext_value))
  }
  out.push(@wire.int_byte(msg.code().bits()))
  for i in 0..<tkl {
    out.push(token[i])
  }
  for i in 0..<length {
    out.push(tail[i])
  }
  Bytes::from_array(out)
}

///|
/// Streaming decoder.  TCP delivers arbitrary chunks, so partial frames are
/// buffered until the announced length arrived.
pub struct Decoder {
  mut buffer : Array[Byte]
}

///|
pub fn Decoder::new() -> Decoder {
  { buffer: [], }
}

///|
/// Bytes waiting for the rest of their frame.
pub fn Decoder::buffered(self : Decoder) -> Int32 {
  self.buffer.length().to_int()
}

///|
/// Append a chunk and return every complete message it completed.
pub fn Decoder::push(
  self : Decoder,
  chunk : Bytes,
) -> Result[Array[@wire.Message], @wire.DecodeError] {
  for i in 0..<chunk.length().to_int() {
    self.buffer.push(chunk[i])
  }
  let messages : Array[@wire.Message] = []
  let mut consumed = 0
  while true {
    let available = self.buffer.length().to_int() - consumed
    if available < 2 {
      break
    }
    let head = @wire.byte_int(self.buffer[consumed])
    let nibble = head >> 4
    let tkl = head & 0xF
    let ext_len = if nibble == 13 {
      1
    } else if nibble == 14 {
      2
    } else if nibble == 15 {
      4
    } else {
      0
    }
    if available < 1 + ext_len + 1 {
      break
    }
    let mut body_len = nibble
    if nibble == 13 {
      body_len = LENGTH_EXT_8 + @wire.byte_int(self.buffer[consumed + 1])
    } else if nibble == 14 {
      let hi = @wire.byte_int(self.buffer[consumed + 1])
      let lo = @wire.byte_int(self.buffer[consumed + 2])
      body_len = LENGTH_EXT_16 + ((hi << 8) | lo)
    } else if nibble == 15 {
      // A four byte length can exceed the 32 bit `Int`; this implementation
      // accepts up to 16 MiB of option plus payload bytes and rejects more.
      let b1 = @wire.byte_int(self.buffer[consumed + 1])
      let b2 = @wire.byte_int(self.buffer[consumed + 2])
      let b3 = @wire.byte_int(self.buffer[consumed + 3])
      let b4 = @wire.byte_int(self.buffer[consumed + 4])
      if b1 > 0x0F {
        return Err(@wire.LengthTooLarge(LENGTH_EXT_32 + (b1 << 24)))
      }
      body_len = LENGTH_EXT_32 + ((b1 << 24) | (b2 << 16) | (b3 << 8) | b4)
    }
    if tkl > 8 {
      return Err(@wire.BadTokenLength(tkl))
    }
    let total = 1 + ext_len + 1 + tkl + body_len
    if available < total {
      break
    }
    let code_at = consumed + 1 + ext_len
    let code = @wire.Code::new(@wire.byte_int(self.buffer[code_at]))
    let token = @wire.slice_bytes(
      Bytes::from_array(self.buffer),
      code_at + 1,
      code_at + 1 + tkl,
    )
    let tail_start = code_at + 1 + tkl
    let tail = @wire.slice_bytes(
      Bytes::from_array(self.buffer),
      tail_start,
      tail_start + body_len,
    )
    let scanned = match @wire.scan_options(tail, 0) {
      Ok(list) => list
      Err(err) => return Err(err)
    }
    let payload = if scanned.payload_start >= body_len {
      Bytes::from_array([])
    } else {
      @wire.slice_bytes(tail, scanned.payload_start, body_len)
    }
    messages.push(
      @wire.Message::new(@wire.Non, code, 0, token)
      .add_options(scanned.options)
      .with_payload(payload),
    )
    consumed = consumed + total
  }
  // Drop the frames that were consumed so the buffer does not grow forever.
  let rest : Array[Byte] = []
  for i in consumed..<self.buffer.length().to_int() {
    rest.push(self.buffer[i])
  }
  self.buffer = rest
  Ok(messages)
}

///|
/// A Capabilities and Settings Message.  `max_message_size` of 0 means "keep the
/// default of 1152".
pub fn csm(max_message_size : Int32, block_wise : Bool) -> @wire.Message {
  let mut msg = @wire.Message::new(@wire.Non, @wire.Code::csm(), 0, b"")
  if max_message_size > 0 {
    msg = msg.add_option(
      @wire.CoapOption::uint(CSM_MAX_MESSAGE_SIZE, max_message_size),
    )
  }
  if block_wise {
    msg = msg.add_option(@wire.CoapOption::flag(CSM_BLOCK_WISE_TRANSFER))
  }
  msg
}

///|
/// A Ping.  The token is echoed back in the Pong, which is how a round trip is
/// measured.
pub fn ping(token : Bytes) -> @wire.Message {
  @wire.Message::new(@wire.Non, @wire.Code::ping(), 0, token)
}

///|
/// The Pong that answers a Ping: same token, optionally carrying the Custody
/// option which promises that everything received before the Ping was handled.
pub fn pong(token : Bytes, custody : Bool) -> @wire.Message {
  let msg = @wire.Message::new(@wire.Non, @wire.Code::pong(), 0, token)
  if custody {
    msg.add_option(@wire.CoapOption::flag(2))
  } else {
    msg
  }
}

///|
/// An orderly shutdown request.
pub fn release() -> @wire.Message {
  @wire.Message::new(@wire.Non, @wire.Code::release(), 0, b"")
}

///|
/// An Abort with a diagnostic payload, sent right before the connection closes.
pub fn abort_message(diagnostic : String) -> @wire.Message {
  @wire.Message::new(@wire.Non, @wire.Code::abort(), 0, b"").with_payload_text(
    diagnostic,
  )
}

///|
/// What a message means on an established connection.
pub(all) enum StreamEvent {
  /// A request for the application.
  Request(@wire.Message)
  /// A response for the application.
  Response(@wire.Message)
  /// The peer announced its capabilities: max message size and block-wise
  /// support.
  PeerCsm(Int32, Bool)
  /// A keepalive that must be answered with a Pong carrying the same token.
  Ping(Bytes)
  /// A Pong, completing a Ping round trip.
  Pong(Bytes)
  /// The peer wants to shut the connection down.
  Release
  /// The peer aborted; the payload is the diagnostic text.
  Abort(String)
}

///|
/// Connection-level state: whether the peer's CSM arrived, and what it said.
pub struct Connection {
  mut csm_received : Bool
  mut remote_max_size : Int32
  mut remote_block_wise : Bool
}

///|
pub fn Connection::new() -> Connection {
  {
    csm_received: false,
    remote_max_size: DEFAULT_MAX_MESSAGE_SIZE,
    remote_block_wise: false,
  }
}

///|
/// The CSM that must be the first message each endpoint sends
/// (RFC 8323 section 3.3).
pub fn Connection::initial_csm(
  max_message_size : Int32,
  block_wise : Bool,
) -> @wire.Message {
  csm(max_message_size, block_wise)
}

///|
pub fn Connection::csm_received(self : Connection) -> Bool {
  self.csm_received
}

///|
pub fn Connection::remote_max_size(self : Connection) -> Int32 {
  self.remote_max_size
}

///|
pub fn Connection::remote_block_wise(self : Connection) -> Bool {
  self.remote_block_wise
}

///|
/// Classify an incoming message and update the connection state.
pub fn Connection::on_message(
  self : Connection,
  msg : @wire.Message,
) -> StreamEvent {
  if msg.code().bits() == @wire.Code::csm().bits() {
    self.csm_received = true
    match msg.uint_option(CSM_MAX_MESSAGE_SIZE) {
      Some(size) => self.remote_max_size = size
      None => ()
    }
    self.remote_block_wise = msg.has_option(CSM_BLOCK_WISE_TRANSFER)
    return PeerCsm(self.remote_max_size, self.remote_block_wise)
  }
  if msg.code().bits() == @wire.Code::ping().bits() {
    return Ping(msg.token())
  }
  if msg.code().bits() == @wire.Code::pong().bits() {
    return Pong(msg.token())
  }
  if msg.code().bits() == @wire.Code::release().bits() {
    return Release
  }
  if msg.code().bits() == @wire.Code::abort().bits() {
    return Abort(@wire.bytes_text(msg.payload()))
  }
  if msg.code().is_request() {
    return Request(msg)
  }
  Response(msg)
}
