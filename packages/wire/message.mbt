///|
/// Message type, the two bits that select the CoAP exchange model
/// (RFC 7252 section 3):
///
/// - `Con` confirmable, retransmitted until ACKed or RSTed
/// - `Non` non-confirmable
/// - `Ack` acknowledgement of a confirmable message
/// - `Rst` reset, "I did not understand that message"
#derive(Eq, Debug)
pub(all) enum MsgType {
  Con
  Non
  Ack
  Rst
}

///|
/// The two-bit wire value: CON 0, NON 1, ACK 2, RST 3.
pub fn MsgType::bits(self : MsgType) -> Int32 {
  match self {
    Con => 0
    Non => 1
    Ack => 2
    Rst => 3
  }
}

///|
/// Decodes the two-bit field.  A version-1 message cannot carry anything else, so every value is valid.
pub fn MsgType::from_bits(bits : Int32) -> MsgType {
  match bits & 0x3 {
    0 => Con
    1 => Non
    2 => Ack
    _ => Rst
  }
}

///|
/// Renders as `CON` / `NON` / `ACK` / `RST`, the form used in the demo traces.
pub impl Show for MsgType with fn to_string(self) {
  match self {
    Con => "CON"
    Non => "NON"
    Ack => "ACK"
    Rst => "RST"
  }
}

///|
/// Returned by the encoder when the message cannot be represented on the
/// wire.  Reachable only through misuse (a token longer than eight bytes, a
/// message id outside `0..=65535`), never from decoded input.
pub(all) enum EncodeError {
  TokenTooLong(Int32)
  MessageIdOutOfRange(Int32)
  PayloadOnEmptyMessage
}

///|
/// Human-readable form, for a caller that logs a failed encode.
pub impl Show for EncodeError with fn to_string(self) {
  match self {
    TokenTooLong(n) => "token is \{n} bytes, CoAP allows at most 8"
    MessageIdOutOfRange(v) => "message id \{v} is outside 0..=65535"
    PayloadOnEmptyMessage => "an empty message must not carry a payload"
  }
}

///|
/// A CoAP message in its decoded form.  `options` keeps every option in
/// wire order, including repetitions, so a proxy can forward unknown options
/// without understanding them.
#derive(Eq, Debug)
pub struct Message {
  version : Int32
  typ : MsgType
  code : Code
  message_id : Int32
  token : Bytes
  options : Array[CoapOption]
  payload : Bytes
}

///|
/// Builds a message with an empty option list and no payload.  `token` and `message_id` are copied as given; `encode` is what rejects an oversized token.
pub fn Message::new(
  typ : MsgType,
  code : Code,
  message_id : Int32,
  token : Bytes,
) -> Message {
  {
    version: 1,
    typ,
    code,
    message_id: message_id & 0xFFFF,
    token,
    options: [],
    payload: Bytes::from_array([]),
  }
}

///|
/// The message type, which decides whether the exchange is confirmable.
pub fn Message::typ(self : Message) -> MsgType {
  self.typ
}

///|
/// The code: a method, a response, `0.00`, or an RFC 8323 signalling code.
pub fn Message::code(self : Message) -> Code {
  self.code
}

///|
/// The 16-bit id that ACK, RST and the deduplication cache key on.
pub fn Message::message_id(self : Message) -> Int32 {
  self.message_id
}

///|
/// The token that matches a response to its request.  At most eight bytes on the wire.
pub fn Message::token(self : Message) -> Bytes {
  self.token
}

///|
/// Every option in wire order, repetitions included.
pub fn Message::options(self : Message) -> Array[CoapOption] {
  self.options
}

///|
/// The payload bytes; empty when the message carried no payload marker.
pub fn Message::payload(self : Message) -> Bytes {
  self.payload
}

///|
/// A copy carrying `payload`, with type, code, id, token and options untouched.
pub fn Message::with_payload(self : Message, payload : Bytes) -> Message {
  {
    version: self.version,
    typ: self.typ,
    code: self.code,
    message_id: self.message_id,
    token: self.token,
    options: self.options,
    payload,
  }
}

///|
/// A copy whose payload is the UTF-8 encoding of `text`.
pub fn Message::with_payload_text(self : Message, text : String) -> Message {
  self.with_payload(@utf8.encode(text))
}

///|
/// A copy with a different code.
pub fn Message::with_code(self : Message, code : Code) -> Message {
  {
    version: self.version,
    typ: self.typ,
    code,
    message_id: self.message_id,
    token: self.token,
    options: self.options,
    payload: self.payload,
  }
}

///|
/// A copy with a different message type.
pub fn Message::with_type(self : Message, typ : MsgType) -> Message {
  {
    version: self.version,
    typ,
    code: self.code,
    message_id: self.message_id,
    token: self.token,
    options: self.options,
    payload: self.payload,
  }
}

///|
/// A copy with a different message id.  Uniqueness within EXCHANGE_LIFETIME is the caller's job.
pub fn Message::with_message_id(self : Message, message_id : Int32) -> Message {
  {
    version: self.version,
    typ: self.typ,
    code: self.code,
    message_id: message_id & 0xFFFF,
    token: self.token,
    options: self.options,
    payload: self.payload,
  }
}

///|
/// A copy with one option appended.  Wire order is decided by `encode`, not by insertion order.
pub fn Message::add_option(self : Message, opt : CoapOption) -> Message {
  let options = self.options.copy()
  options.push(opt)
  {
    version: self.version,
    typ: self.typ,
    code: self.code,
    message_id: self.message_id,
    token: self.token,
    options,
    payload: self.payload,
  }
}

///|
/// A copy with one option appended.  Wire order is decided by `encode`, not by insertion order.
pub fn Message::add_options(
  self : Message,
  opts : Array[CoapOption],
) -> Message {
  let options = self.options.copy()
  for opt in opts {
    options.push(opt)
  }
  {
    version: self.version,
    typ: self.typ,
    code: self.code,
    message_id: self.message_id,
    token: self.token,
    options,
    payload: self.payload,
  }
}

///|
/// First option with the given number, or `None`.
pub fn Message::option(self : Message, number : Int32) -> CoapOption? {
  for opt in self.options {
    if opt.number == number {
      return Some(opt)
    }
  }
  None
}

///|
/// Every occurrence of an option number, in wire order.
pub fn Message::options_of(self : Message, number : Int32) -> Array[CoapOption] {
  let out : Array[CoapOption] = []
  for opt in self.options {
    if opt.number == number {
      out.push(opt)
    }
  }
  out
}

///|
/// True when at least one option with this number is present.
pub fn Message::has_option(self : Message, number : Int32) -> Bool {
  match self.option(number) {
    Some(_) => true
    None => false
  }
}

///|
/// Unsigned integer option value, e.g. Observe, Max-Age, Content-Format.
pub fn Message::uint_option(self : Message, number : Int32) -> Int32? {
  match self.option(number) {
    Some(opt) => opt.uint_value()
    None => None
  }
}

///|
/// The request path assembled from the Uri-Path options.  Always starts with
/// `/`; a request that targets the origin root yields `/`.
pub fn Message::uri_path(self : Message) -> String {
  let buf = @buffer.Buffer(capacity=64)
  buf.write_utf8("/")
  let mut first = true
  for opt in self.options {
    if opt.number == OPT_URI_PATH {
      if !first {
        buf.write_utf8("/")
      }
      buf.write_utf8(bytes_text(opt.value))
      first = false
    }
  }
  bytes_text(buf.to_bytes())
}

///|
/// Replace the Uri-Path options with the segments of `path`.  Empty segments
/// are dropped, matching the URI syntax of RFC 3986.
pub fn Message::set_uri_path(self : Message, path : String) -> Message {
  let kept : Array[CoapOption] = []
  for opt in self.options {
    if opt.number != OPT_URI_PATH {
      kept.push(opt)
    }
  }
  for segment in path.split("/") {
    if segment.length() > 0 {
      kept.push(CoapOption::text(OPT_URI_PATH, segment.to_owned()))
    }
  }
  let rebuilt = Message::new(self.typ, self.code, self.message_id, self.token)
    .add_options(kept)
    .with_payload(self.payload)
  rebuilt.with_type(self.typ)
}

///|
/// Query string assembled from Uri-Query options, joined with `&`, without a
/// leading `?`.  Empty when the request carries no query.
pub fn Message::uri_query(self : Message) -> String {
  join_option_text(self.options, OPT_URI_QUERY, "&")
}

///|
/// Set the Uri-Query options from a `a=1&b=2` string.
pub fn Message::set_uri_query(self : Message, query : String) -> Message {
  let kept : Array[CoapOption] = []
  for opt in self.options {
    if opt.number != OPT_URI_QUERY {
      kept.push(opt)
    }
  }
  if query.length() > 0 {
    for part in query.split("&") {
      if part.length() > 0 {
        kept.push(CoapOption::text(OPT_URI_QUERY, part.to_owned()))
      }
    }
  }
  let rebuilt = Message::new(self.typ, self.code, self.message_id, self.token)
    .add_options(kept)
    .with_payload(self.payload)
  rebuilt.with_type(self.typ)
}

///|
/// Content-Format of the payload, if present.
pub fn Message::content_format(self : Message) -> Int32? {
  self.uint_option(OPT_CONTENT_FORMAT)
}

///|
/// Encode the message to its wire representation.
///
/// The token must be at most eight bytes and the message id must fit in 16
/// bits; both are guaranteed by `Message::new` plus the option builders, so
/// the error path only fires on hand-built garbage.
pub fn Message::encode(self : Message) -> Result[Bytes, EncodeError] {
  let n_token = self.token.length().to_int()
  if n_token > 8 {
    return Err(TokenTooLong(n_token))
  }
  if self.message_id < 0 || self.message_id > 0xFFFF {
    return Err(MessageIdOutOfRange(self.message_id))
  }
  if self.code.is_empty() &&
    (n_token > 0 || self.options.length() > 0 || self.payload.length() > 0) {
    return Err(PayloadOnEmptyMessage)
  }
  let out : Array[Byte] = []
  out.push(int_byte((1 << 6) | (self.typ.bits() << 4) | n_token))
  out.push(int_byte(self.code.bits()))
  out.push(int_byte(self.message_id >> 8))
  out.push(int_byte(self.message_id))
  for i in 0..<n_token {
    out.push(self.token[i])
  }
  let mut last = 0
  for opt in sort_options(self.options) {
    encode_option(out, last, opt)
    last = opt.number
  }
  if self.payload.length() > 0 {
    out.push(b'\xff')
    for i in 0..<self.payload.length().to_int() {
      out.push(self.payload[i])
    }
  }
  Ok(Bytes::from_array(out))
}

///|
/// Decode a datagram.  Every structural error is reported instead of being
/// silently repaired, which is what RFC 7252 section 4.2 asks of a recipient.
pub fn Message::decode(data : Bytes) -> Result[Message, DecodeError] {
  let n = data.length().to_int()
  if n < 4 {
    return Err(Truncated(0))
  }
  let head = byte_int(data[0])
  let version = head >> 6
  if version != 1 {
    return Err(BadVersion(version))
  }
  let typ = MsgType::from_bits((head >> 4) & 0x3)
  let n_token = head & 0xF
  if n_token > 8 {
    return Err(BadTokenLength(n_token))
  }
  if n < 4 + n_token {
    return Err(Truncated(4))
  }
  let code = Code::new(byte_int(data[1]))
  let message_id = (byte_int(data[2]) << 8) | byte_int(data[3])
  let token = slice_bytes(data, 4, 4 + n_token)
  if code.is_empty() {
    if n_token != 0 || n != 4 {
      return Err(EmptyMessageWithBody)
    }
    return Ok(Message::new(typ, code, message_id, token))
  }
  let scanned = match scan_options(data, 4 + n_token) {
    Ok(list) => list
    Err(err) => return Err(err)
  }
  let payload = if scanned.payload_start >= n {
    Bytes::from_array([])
  } else {
    slice_bytes(data, scanned.payload_start, n)
  }
  Ok({
    version: 1,
    typ,
    code,
    message_id,
    token,
    options: scanned.options,
    payload,
  })
}

///|
/// A one-line rendering used by the demo program and by the trace tests.
pub fn Message::to_line(self : Message) -> String {
  let buf = @buffer.Buffer(capacity=64)
  buf.write_utf8("\{self.typ}")
  buf.write_utf8(
    " mid=\{self.message_id} \{self.code.reason()} tok=\{hex_encode(self.token)} path=\{self.uri_path()}",
  )
  let query = self.uri_query()
  if query.length() > 0 {
    buf.write_utf8("?\{query}")
  }
  buf.write_utf8(" payload=\{self.payload.length().to_int()}B")
  bytes_text(buf.to_bytes())
}
