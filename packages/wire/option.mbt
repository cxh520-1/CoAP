///|
/// CoAP option numbers used by this implementation.  The table is the subset
/// of the IANA registry that RFC 7252, RFC 7641, RFC 7959 and RFC 8613 need;
/// unknown numbers are still preserved by the codec so that proxies do not
/// corrupt traffic.
pub const OPT_IF_MATCH : Int32 = 1

///|
/// Uri-Host, option 3: the authority the request is addressed to.
pub const OPT_URI_HOST : Int32 = 3

///|
/// ETag, option 4: validator of a representation (RFC 7252 section 5.10.6).
pub const OPT_ETAG : Int32 = 4

///|
/// If-None-Match, option 5: an empty option making the request conditional on the resource not existing yet.
pub const OPT_IF_NONE_MATCH : Int32 = 5

///|
/// Observe, option 6: subscribe, cancel, or mark a notification (RFC 7641 section 2).
pub const OPT_OBSERVE : Int32 = 6

///|
/// Uri-Port, option 7: the transport port of the target.
pub const OPT_URI_PORT : Int32 = 7

///|
/// Location-Path, option 8: one path segment of the resource a `2.01 Created` points at.
pub const OPT_LOCATION_PATH : Int32 = 8

///|
/// OSCORE, option 9: the end-to-end security option of RFC 8613. Critical, so a peer that does not know it must reject the message rather than process it unprotected.
pub const OPT_OSCORE : Int32 = 9

///|
/// Uri-Path, option 11: one segment per occurrence; the codec keeps repeating numbers in insertion order.
pub const OPT_URI_PATH : Int32 = 11

///|
/// Content-Format, option 12: the media type of the payload (RFC 7252 section 12.3).
pub const OPT_CONTENT_FORMAT : Int32 = 12

///|
/// Max-Age, option 14: freshness lifetime in seconds; absent means 60.
pub const OPT_MAX_AGE : Int32 = 14

///|
/// Uri-Query, option 15: one query component per occurrence.
pub const OPT_URI_QUERY : Int32 = 15

///|
/// Hop-Limit, option 16: decremented by each proxy, and reaching zero yields `4.08` (RFC 8768).
pub const OPT_HOP_LIMIT : Int32 = 16

///|
/// Accept, option 17: the content formats the client is willing to receive.
pub const OPT_ACCEPT : Int32 = 17

///|
/// Location-Query, option 20: one query component of the URI a `2.01 Created` points at.
pub const OPT_LOCATION_QUERY : Int32 = 20

///|
/// Block2, option 23: request or carry one block of the response body (RFC 7959).
pub const OPT_BLOCK2 : Int32 = 23

///|
/// Block1, option 27: carry one block of the request body (RFC 7959).
pub const OPT_BLOCK1 : Int32 = 27

///|
/// Size2, option 28: the total size of a response body, so the client can allocate before the first block.
pub const OPT_SIZE2 : Int32 = 28

///|
/// Proxy-Uri, option 35: the absolute URI of the target when a forward proxy is asked to fetch it.
pub const OPT_PROXY_URI : Int32 = 35

///|
/// Proxy-Scheme, option 39: the scheme of a forward-proxied request (RFC 7252 section 6.4).
pub const OPT_PROXY_SCHEME : Int32 = 39

///|
/// Size1, option 60: the total size of a request body; this server answers `4.13` before the first block when it exceeds the limit.
pub const OPT_SIZE1 : Int32 = 60

///|
/// Echo, option 252: asks the peer to prove possession of a fresh security context (RFC 9175).
pub const OPT_ECHO : Int32 = 252

///|
/// No-Response, option 258: suppresses responses of the selected classes (RFC 7967).
pub const OPT_NO_RESPONSE : Int32 = 258

///|
/// Media types that this project uses.  Only the numbers matter on the wire.
pub const CT_TEXT_PLAIN : Int32 = 0

///|
/// application/link-format, content format 40: the CoRE Link Format of RFC 6690.
pub const CT_LINK_FORMAT : Int32 = 40

///|
/// application/xml, content format 41.
pub const CT_XML : Int32 = 41

///|
/// application/octet-stream, content format 42.
pub const CT_OCTET_STREAM : Int32 = 42

///|
/// application/exi, content format 47.
pub const CT_EXI : Int32 = 47

///|
/// application/json, content format 50.
pub const CT_JSON : Int32 = 50

///|
/// application/cbor, content format 60.
pub const CT_CBOR : Int32 = 60

///|
/// One option instance: a number plus an opaque value whose meaning depends
/// on the number.  The codec never interprets values; typed accessors do.
#derive(Eq, Debug)
pub struct CoapOption {
  number : Int32
  value : Bytes
}

///|
/// Builds an option from a raw number and already-encoded value bytes.  No
/// validation happens here: the codec treats every value as opaque, and typed
/// accessors such as `uint_value` do the interpreting.
pub fn CoapOption::new(number : Int32, value : Bytes) -> CoapOption {
  { number, value, }
}

///|
/// A text-valued option such as Uri-Path or Uri-Host.
pub fn CoapOption::text(number : Int32, text : String) -> CoapOption {
  { number, value: @utf8.encode(text), }
}

///|
/// An empty option such as If-None-Match.
pub fn CoapOption::flag(number : Int32) -> CoapOption {
  { number, value: Bytes::from_array([]), }
}

///|
/// An unsigned integer option, encoded in the shortest big-endian form as
/// required by RFC 7252 section 3.2.  Zero encodes to a zero-length value.
pub fn CoapOption::uint(number : Int32, value : Int32) -> CoapOption {
  let v = value & 0xFFFFFFFF
  let arr : Array[Byte] = []
  if v >= 0x1000000 {
    arr.push(int_byte(v >> 24))
    arr.push(int_byte(v >> 16))
    arr.push(int_byte(v >> 8))
    arr.push(int_byte(v))
  } else if v >= 0x10000 {
    arr.push(int_byte(v >> 16))
    arr.push(int_byte(v >> 8))
    arr.push(int_byte(v))
  } else if v >= 0x100 {
    arr.push(int_byte(v >> 8))
    arr.push(int_byte(v))
  } else if v >= 1 {
    arr.push(int_byte(v))
  }
  { number, value: Bytes::from_array(arr), }
}

///|
/// The option number, which also decides the wire order and whether the
/// option is critical (odd) or elective (even).
pub fn CoapOption::number(self : CoapOption) -> Int32 {
  self.number
}

///|
/// The raw value bytes, byte for byte as they appear on the wire.
pub fn CoapOption::value(self : CoapOption) -> Bytes {
  self.value
}

///|
/// Big-endian unsigned value.  `None` when the value is longer than four
/// bytes, which RFC 7252 forbids for every option defined today.
pub fn CoapOption::uint_value(self : CoapOption) -> Int32? {
  let n = self.value.length().to_int()
  if n > 4 {
    return None
  }
  let mut v = 0
  for i in 0..<n {
    v = (v << 8) | byte_int(self.value[i])
  }
  Some(v)
}

///|
/// UTF-8 text value, used by Uri-Path, Uri-Host and friends.
pub fn CoapOption::text_value(self : CoapOption) -> String {
  bytes_text(self.value)
}

///|
/// True when the option carries no value at all, as If-None-Match does.
pub fn CoapOption::is_empty(self : CoapOption) -> Bool {
  self.value.length() == 0
}

///|
/// Options as they appear after decoding, together with the offset at which
/// the payload begins (or the buffer length when there is no payload).
pub struct OptionList {
  options : Array[CoapOption]
  payload_start : Int32
}

///|
/// Decode the option sequence starting at `start`.
///
/// The loop mirrors RFC 7252 section 3.1: each option begins with a byte that
/// packs a 4-bit delta and a 4-bit length.  The values 13 and 14 escape to a
/// one- or two-byte extension; 15 means "payload marker" in the delta position
/// and is reserved in the length position.
pub fn scan_options(
  data : Bytes,
  start : Int32,
) -> Result[OptionList, DecodeError] {
  let n = data.length().to_int()
  let options : Array[CoapOption] = []
  let mut i = start
  let mut last = 0
  while i < n {
    let head = byte_int(data[i])
    if head == 0xFF {
      if i + 1 >= n {
        return Err(EmptyPayload(i))
      }
      return Ok({ options, payload_start: i + 1, })
    }
    let head_offset = i
    let mut delta = head >> 4
    let mut len = head & 0xF
    i = i + 1
    if delta == 13 {
      if i >= n {
        return Err(Truncated(i))
      }
      delta = 13 + byte_int(data[i])
      i = i + 1
    } else if delta == 14 {
      if i + 1 >= n {
        return Err(Truncated(i))
      }
      delta = 269 + ((byte_int(data[i]) << 8) | byte_int(data[i + 1]))
      i = i + 2
    } else if delta == 15 {
      return Err(ReservedNibble(head_offset))
    }
    if len == 13 {
      if i >= n {
        return Err(Truncated(i))
      }
      len = 13 + byte_int(data[i])
      i = i + 1
    } else if len == 14 {
      if i + 1 >= n {
        return Err(Truncated(i))
      }
      len = 269 + ((byte_int(data[i]) << 8) | byte_int(data[i + 1]))
      i = i + 2
    } else if len == 15 {
      return Err(ReservedNibble(head_offset))
    }
    if i + len > n {
      return Err(Truncated(i))
    }
    options.push({ number: last + delta, value: slice_bytes(data, i, i + len), })
    i = i + len
    last = last + delta
  }
  Ok({ options, payload_start: n, })
}

///|
/// Split a value into the wire nibble plus the number of extension bytes and
/// the extension value, following the same table as the decoder.
fn split_nibble(v : Int32) -> (Int32, Int32, Int32) {
  if v < 13 {
    (v, 0, 0)
  } else if v < 269 {
    (13, 1, v - 13)
  } else {
    (14, 2, v - 269)
  }
}

///|
/// Append the encoding of `opt` to `out`, given the previously emitted option
/// number `last` (deltas are relative to it).
pub fn encode_option(out : Array[Byte], last : Int32, opt : CoapOption) -> Unit {
  let (delta_nibble, delta_ext_len, delta_ext) = split_nibble(opt.number - last)
  let (len_nibble, len_ext_len, len_ext) = split_nibble(
    opt.value.length().to_int(),
  )
  out.push(int_byte((delta_nibble << 4) | len_nibble))
  if delta_ext_len == 1 {
    out.push(int_byte(delta_ext))
  } else if delta_ext_len == 2 {
    out.push(int_byte(delta_ext >> 8))
    out.push(int_byte(delta_ext))
  }
  if len_ext_len == 1 {
    out.push(int_byte(len_ext))
  } else if len_ext_len == 2 {
    out.push(int_byte(len_ext >> 8))
    out.push(int_byte(len_ext))
  }
  for i in 0..<opt.value.length().to_int() {
    out.push(opt.value[i])
  }
}

///|
/// Stable sort by option number.  RFC 7252 requires ascending order on the
/// wire; keeping equal numbers in insertion order preserves the repetition
/// order of Uri-Path and Uri-Query segments.
pub fn sort_options(options : Array[CoapOption]) -> Array[CoapOption] {
  let order : Array[Int32] = []
  let n = options.length().to_int()
  for i in 0..<n {
    order.push(i)
  }
  for i in 1..<n {
    let current = order[i]
    let key = options[current].number
    let mut j = i - 1
    while j >= 0 && options[order[j]].number > key {
      order[j + 1] = order[j]
      j = j - 1
    }
    order[j + 1] = current
  }
  let sorted : Array[CoapOption] = []
  for k in order {
    sorted.push(options[k])
  }
  sorted
}

///|
/// Join the text values of every option with the given number using
/// `separator`, e.g. the segments of Uri-Path into `/a/b`.
pub fn join_option_text(
  options : Array[CoapOption],
  number : Int32,
  separator : String,
) -> String {
  let buf = @buffer.Buffer(capacity=64)
  let mut first = true
  for opt in options {
    if opt.number == number {
      if !first {
        buf.write_utf8(separator)
      }
      buf.write_utf8(bytes_text(opt.value))
      first = false
    }
  }
  bytes_text(buf.to_bytes())
}

///|
/// The decoded options in the order they appeared on the wire.
///
/// Exposed so that a layer which carries a CoAP message inside another one
/// (OSCORE keeps a whole message in a ciphertext) can rebuild it without
/// re-parsing the header itself.
pub fn OptionList::options(self : OptionList) -> Array[CoapOption] {
  self.options
}

///|
/// Offset of the first payload byte, or the end of the buffer when the message
/// carried no payload marker.
pub fn OptionList::payload_start(self : OptionList) -> Int32 {
  self.payload_start
}
