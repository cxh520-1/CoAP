///|
/// A CoAP code is eight bits wide: three bits of class and five bits of
/// detail, as described in RFC 7252 section 3.  The response code `2.05` is
/// therefore stored as `0x45`, and `0.01` (GET) as `0x01`.
///
/// The same eight-bit space is reused by RFC 8323 for signalling messages
/// (`7.01` CSM, `7.02` Ping, `7.03` Pong, `7.04` Release, `7.05` Abort).
#derive(Eq, Debug)
pub struct Code {
  bits : Int32
}

///|
/// Wraps a raw eight-bit value, masking off anything above bit 7.
pub fn Code::new(bits : Int32) -> Code {
  { bits: bits & 0xFF, }
}

///|
/// Builds a code from its two halves: `class_` is masked to three bits and
/// `detail` to five, so `from_parts(2, 5).to_dotted()` is `"2.05"`.
pub fn Code::from_parts(class_ : Int32, detail : Int32) -> Code {
  { bits: ((class_ & 0x7) << 5) | (detail & 0x1F), }
}

///|
/// The packed eight-bit value, i.e. what actually goes on the wire.
pub fn Code::bits(self : Code) -> Int32 {
  self.bits
}

///|
/// The class, 0 through 7: 0 for requests, 2 through 5 for responses, and 7
/// for reliable-transport signalling.
pub fn Code::class_(self : Code) -> Int32 {
  self.bits >> 5
}

///|
/// The detail within the class, 0 through 31.  In the dotted form this is the
/// part after the dot, zero-padded to two digits when below ten.
pub fn Code::detail(self : Code) -> Int32 {
  self.bits & 0x1F
}

///|
/// The empty message, `0.00`, used for bare ACKs (separate responses,
/// RFC 7252 section 5.2.2) and for RST.
pub fn Code::empty_message() -> Code {
  { bits: 0, }
}

///|
/// The GET method, `0.01` (RFC 7252 section 5.8.1).
pub fn Code::get() -> Code {
  { bits: 0x01, }
}

///|
/// The POST method, `0.02` (RFC 7252 section 5.8.2).
pub fn Code::post() -> Code {
  { bits: 0x02, }
}

///|
/// The PUT method, `0.03` (RFC 7252 section 5.8.3).
pub fn Code::put() -> Code {
  { bits: 0x03, }
}

///|
/// The DELETE method, `0.04` (RFC 7252 section 5.8.4).
pub fn Code::delete() -> Code {
  { bits: 0x04, }
}

///|
/// The FETCH method, `0.05` (RFC 8132).
pub fn Code::fetch() -> Code {
  { bits: 0x05, }
}

///|
/// The PATCH method, `0.06` (RFC 8132).
pub fn Code::patch() -> Code {
  { bits: 0x06, }
}

///|
/// The iPATCH method, `0.07` (RFC 8132).
pub fn Code::ipatch() -> Code {
  { bits: 0x07, }
}

///|
/// `2.01 Created`, returned when a POST or PUT created a new resource.
pub fn Code::created() -> Code {
  { bits: 0x41, }
}

///|
/// `2.02 Deleted`, returned when a DELETE removed the resource.
pub fn Code::deleted() -> Code {
  { bits: 0x42, }
}

///|
/// `2.03 Valid`, the empty response to a GET whose ETag still matches
/// (RFC 7252 section 5.10.6).
pub fn Code::valid() -> Code {
  { bits: 0x43, }
}

///|
/// `2.04 Changed`, returned when a PUT or POST updated a resource in place.
pub fn Code::changed() -> Code {
  { bits: 0x44, }
}

///|
/// `2.05 Content`, carrying the representation of a GET.
pub fn Code::content() -> Code {
  { bits: 0x45, }
}

///|
/// `2.31 Continue`, the interim reply to a Block1 request that has more
/// blocks to come (RFC 7959 section 2.5).
pub fn Code::continue_() -> Code {
  { bits: 0x5F, }
}

///|
/// `4.00 Bad Request`: the request was malformed.
pub fn Code::bad_request() -> Code {
  { bits: 0x80, }
}

///|
/// `4.01 Unauthorized`: the client is not authorized to perform the request.
pub fn Code::unauthorized() -> Code {
  { bits: 0x81, }
}

///|
/// `4.02 Bad Option`: a critical option was unrecognized or malformed.
pub fn Code::bad_option() -> Code {
  { bits: 0x82, }
}

///|
/// `4.03 Forbidden`: the request is understood but refused.
pub fn Code::forbidden() -> Code {
  { bits: 0x83, }
}

///|
/// `4.04 Not Found`: no resource matches the request URI.
pub fn Code::not_found() -> Code {
  { bits: 0x84, }
}

///|
/// `4.05 Method Not Allowed`: the resource exists but does not implement the
/// method (RFC 7252 section 5.9.2).
pub fn Code::method_not_allowed() -> Code {
  { bits: 0x85, }
}

///|
/// `4.06 Not Acceptable`: none of the requested content formats is available.
pub fn Code::not_acceptable() -> Code {
  { bits: 0x86, }
}

///|
/// `4.08 Request Entity Incomplete`: the blocks of a Block1 body did not
/// arrive in order or did not add up (RFC 7959 section 2.5).
pub fn Code::request_entity_incomplete() -> Code {
  { bits: 0x88, }
}

///|
/// `4.09 Conflict`: the request conflicts with the current state.
pub fn Code::conflict() -> Code {
  { bits: 0x89, }
}

///|
/// `4.12 Precondition Failed`: an `If-Match` or `If-None-Match` condition did
/// not hold (RFC 7252 section 5.10.8).
pub fn Code::precondition_failed() -> Code {
  { bits: 0x8C, }
}

///|
/// `4.13 Request Entity Too Large`: the body exceeds the server's limit; the
/// response carries the acceptable size back in Size1 (RFC 7959 section 2.5).
pub fn Code::request_entity_too_large() -> Code {
  { bits: 0x8D, }
}

///|
/// `4.15 Unsupported Content-Format`: the request body uses a format the
/// resource cannot accept (RFC 7252 section 5.10.3).
pub fn Code::unsupported_content_format() -> Code {
  { bits: 0x8F, }
}

///|
/// `5.00 Internal Server Error`: the server hit an unexpected condition.
pub fn Code::internal_server_error() -> Code {
  { bits: 0xA0, }
}

///|
/// `5.01 Not Implemented`: the server does not support the functionality the
/// request needs.
pub fn Code::not_implemented() -> Code {
  { bits: 0xA1, }
}

///|
/// `5.02 Bad Gateway`: a proxy received an invalid response from upstream.
pub fn Code::bad_gateway() -> Code {
  { bits: 0xA2, }
}

///|
/// `5.03 Service Unavailable`: the server is temporarily overloaded or down.
pub fn Code::service_unavailable() -> Code {
  { bits: 0xA3, }
}

///|
/// `5.04 Gateway Timeout`: a proxy did not get an answer from upstream in
/// time.
pub fn Code::gateway_timeout() -> Code {
  { bits: 0xA4, }
}

///|
/// `5.05 Proxying Not Supported`: the request asked for a proxy this endpoint
/// will not be.
pub fn Code::proxying_not_supported() -> Code {
  { bits: 0xA5, }
}

///|
/// RFC 8323 signalling codes live in class 7 and are only valid on reliable
/// transports.
///
/// `7.01 CSM`, the capability and settings message that must open a
/// connection.
pub fn Code::csm() -> Code {
  { bits: 0xE1, }
}

///|
/// `7.02 Ping`, a keepalive probe (RFC 8323 section 5.4).
pub fn Code::ping() -> Code {
  { bits: 0xE2, }
}

///|
/// `7.03 Pong`, the reply to a Ping, echoing its token (RFC 8323
/// section 5.4).
pub fn Code::pong() -> Code {
  { bits: 0xE3, }
}

///|
/// `7.04 Release`, a graceful shutdown hint (RFC 8323 section 5.5).
pub fn Code::release() -> Code {
  { bits: 0xE4, }
}

///|
/// `7.05 Abort`, an abnormal shutdown carrying a diagnostic payload
/// (RFC 8323 section 5.6).
pub fn Code::abort() -> Code {
  { bits: 0xE5, }
}

///|
/// True for `0.00`, the empty message used by bare ACKs and RSTs.
pub fn Code::is_empty(self : Code) -> Bool {
  self.bits == 0
}

///|
/// True for a method: class 0 with a non-zero detail, so `0.00` does not
/// count.
pub fn Code::is_request(self : Code) -> Bool {
  self.class_() == 0 && self.detail() != 0
}

///|
/// True for classes 2 through 5, the response range.
pub fn Code::is_response(self : Code) -> Bool {
  self.class_() >= 2 && self.class_() <= 5
}

///|
/// True for class 2, `2.01` through `2.31`.
pub fn Code::is_success(self : Code) -> Bool {
  self.class_() == 2
}

///|
/// True for class 4, the client-error range.
pub fn Code::is_client_error(self : Code) -> Bool {
  self.class_() == 4
}

///|
/// True for class 5, the server-error range.
pub fn Code::is_server_error(self : Code) -> Bool {
  self.class_() == 5
}

///|
/// Class 7 is reserved for the reliable-transport signalling messages of
/// RFC 8323.
pub fn Code::is_signaling(self : Code) -> Bool {
  self.class_() == 7
}

///|
/// The canonical dotted form, e.g. `2.05` or `4.04`.
pub fn Code::to_dotted(self : Code) -> String {
  let d = self.detail()
  if d < 10 {
    "\{self.class_()}.0\{d}"
  } else {
    "\{self.class_()}.\{d}"
  }
}

///|
/// A short human readable description, useful in logs and in the CLI demo.
pub fn Code::reason(self : Code) -> String {
  match self.bits {
    0x00 => "Empty"
    0x01 => "GET"
    0x02 => "POST"
    0x03 => "PUT"
    0x04 => "DELETE"
    0x05 => "FETCH"
    0x06 => "PATCH"
    0x07 => "iPATCH"
    0x41 => "2.01 Created"
    0x42 => "2.02 Deleted"
    0x43 => "2.03 Valid"
    0x44 => "2.04 Changed"
    0x45 => "2.05 Content"
    0x5F => "2.31 Continue"
    0x80 => "4.00 Bad Request"
    0x81 => "4.01 Unauthorized"
    0x82 => "4.02 Bad Option"
    0x83 => "4.03 Forbidden"
    0x84 => "4.04 Not Found"
    0x85 => "4.05 Method Not Allowed"
    0x86 => "4.06 Not Acceptable"
    0x88 => "4.08 Request Entity Incomplete"
    0x89 => "4.09 Conflict"
    0x8C => "4.12 Precondition Failed"
    0x8D => "4.13 Request Entity Too Large"
    0x8F => "4.15 Unsupported Content-Format"
    0xA0 => "5.00 Internal Server Error"
    0xA1 => "5.01 Not Implemented"
    0xA2 => "5.02 Bad Gateway"
    0xA3 => "5.03 Service Unavailable"
    0xA4 => "5.04 Gateway Timeout"
    0xA5 => "5.05 Proxying Not Supported"
    0xE1 => "7.01 CSM"
    0xE2 => "7.02 Ping"
    0xE3 => "7.03 Pong"
    0xE4 => "7.04 Release"
    0xE5 => "7.05 Abort"
    _ => "Code \{self.to_dotted()}"
  }
}

///|
/// Renders as the dotted form, so `"\{code}"` reads as `2.05`.
pub impl Show for Code with fn to_string(self) {
  self.to_dotted()
}
