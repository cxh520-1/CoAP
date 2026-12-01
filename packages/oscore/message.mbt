///|
/// Turning a CoAP message into an OSCORE message and back, RFC 8613 section 4.
///
/// The transformation keeps the CoAP envelope and replaces its contents: the
/// code, the Class E options and the payload move into a ciphertext, the Class U
/// options stay visible for proxies, and an OSCORE option carries the Partial IV
/// and the sender identifier.  The outer code is flattened to POST for requests
/// and 2.04 for responses so that an observer of the wire cannot tell a GET from
/// a DELETE.
///
/// Class I options are not implemented because RFC 8613 section 4.1.2 states
/// that no Class I options are currently defined.  If one is ever registered,
/// the AAD construction here needs an extra `options` byte string.
pub(all) enum OscoreError {
  /// The message carries no OSCORE option.
  MissingOption
  MalformedOption
  /// The inner plaintext could not be parsed as a CoAP message fragment.
  MalformedInner(String)
  /// The AEAD tag did not verify, or the reply replayed a Partial IV.
  DecryptionFailed
  /// A response arrived whose request is no longer known.
  UnknownRequest
}

///|
/// The result of applying OSCORE to a message.
///
/// `piv` and `kid` are the ones that were used on the wire.  A server needs them
/// to protect the response, because the response authenticates the request.
pub struct Secured {
  message : @wire.Message
  piv : Bytes
  kid : Bytes
}

///|
/// The transformed message.
pub fn Secured::message(self : Secured) -> @wire.Message {
  self.message
}

///|
/// The Partial IV carried by this message, empty when it reused the request's.
pub fn Secured::piv(self : Secured) -> Bytes {
  self.piv
}

///|
/// The sender identifier carried by this message, empty when absent.
pub fn Secured::kid(self : Secured) -> Bytes {
  self.kid
}

///|
/// Option number of the OSCORE option (RFC 8613 section 2).
pub const OPT_OSCORE : Int32 = 9

///|
/// Options that stay readable on the wire.  Uri-Host and Uri-Port have to be
/// visible for a forward proxy to route the message; everything else is
/// encrypted, including Uri-Path and Uri-Query, which is the point of OSCORE.
fn is_class_u(number : Int32) -> Bool {
  number == 3 || number == 7
}

///|
/// The `aad_array` of RFC 8613 section 5.4:
///
/// ```text
/// aad_array = [ 1, [10], request_kid, request_piv, options ]
/// ```
///
/// `options` is the serialized Class I option set, which is always empty here.
fn aad_array(kid : Bytes, piv : Bytes) -> Bytes {
  let algorithm = @crypto.cat(cbor_array(1), cbor_uint(10))
  let head = @crypto.cat(
    @crypto.cat(@crypto.cat(cbor_array(5), cbor_uint(1)), algorithm),
    cbor_bytes(kid),
  )
  @crypto.cat(@crypto.cat(head, cbor_bytes(piv)), cbor_bytes(b""))
}

///|
/// The AEAD additional authenticated data: the COSE external AAD wrapper around
/// `aad_array`, with the algorithm label "Encrypt0" and an empty protected
/// header.
fn additional_data(kid : Bytes, piv : Bytes) -> Bytes {
  let head = @crypto.cat(
    @crypto.cat(cbor_array(3), cbor_text("Encrypt0")),
    cbor_bytes(b""),
  )
  @crypto.cat(head, cbor_bytes(aad_array(kid, piv)))
}

///|
/// The plaintext of an OSCORE message: the real code, the Class E options and
/// the payload, with no header at all.
fn inner_plaintext(msg : @wire.Message) -> Bytes {
  let out : Array[Byte] = [(msg.code().bits() & 0xFF).to_byte()]
  let mut last : Int32 = 0
  for opt in @wire.sort_options(msg.options()) {
    if !is_class_u(opt.number()) {
      @wire.encode_option(out, last, opt)
      last = opt.number()
    }
  }
  let payload = msg.payload()
  if payload.length().to_int() > 0 {
    out.push(b'\xff')
    for i in 0..<payload.length().to_int() {
      out.push(payload[i])
    }
  }
  Bytes::from_array(out)
}

///|
/// Rebuild a CoAP message from an inner plaintext, borrowing the header of the
/// message that carried it.
fn decode_inner(
  data : Bytes,
  typ : @wire.MsgType,
  message_id : Int32,
  token : Bytes,
) -> Result[@wire.Message, OscoreError] {
  let n = data.length().to_int()
  if n == 0 {
    return Err(MalformedInner("empty inner plaintext"))
  }
  let code = @wire.Code::new(data[0].to_int())
  let scanned = @wire.scan_options(data, 1)
  let (options, payload_start) = match scanned {
    Ok(list) => (list.options(), list.payload_start())
    Err(_) => return Err(MalformedInner("inner options do not parse"))
  }
  let payload = if payload_start < n {
    @crypto.cut(data, payload_start, n)
  } else {
    b""
  }
  Ok(
    @wire.Message::new(typ, code, message_id, token)
    .add_options(options)
    .with_payload(payload),
  )
}

///|
/// Protect a request, minting the next Partial IV of the context.
pub fn protect_request(
  context : SecurityContext,
  request : @wire.Message,
) -> Secured {
  let piv = context.next_piv()
  let packet = @crypto.ccm_seal(
    context.sender_key,
    context.sender_nonce(piv),
    additional_data(context.sender_id, piv),
    inner_plaintext(request),
    8,
  )
  let mut outer = @wire.Message::new(
    request.typ(),
    @wire.Code::post(),
    request.message_id(),
    request.token(),
  )
  for opt in request.options() {
    if is_class_u(opt.number()) {
      outer = outer.add_option(opt)
    }
  }
  let option = OscoreOption::new(piv, context.sender_id)
  outer = outer.add_option(@wire.CoapOption::new(OPT_OSCORE, option.encode()))
  { message: outer.with_payload(packet), piv, kid: context.sender_id, }
}

///|
/// Open a protected request.  The replay window is the caller's business: this
/// function only proves that the message is authentic.
pub fn unprotect_request(
  context : SecurityContext,
  outer : @wire.Message,
) -> Result[Secured, OscoreError] {
  let option = match outer.option(OPT_OSCORE) {
    None => return Err(MissingOption)
    Some(found) => found
  }
  let parsed = match OscoreOption::decode(option.value()) {
    None => return Err(MalformedOption)
    Some(parsed) => parsed
  }
  let piv = parsed.piv
  if piv.length().to_int() == 0 {
    // A request must mint a Partial IV: without one the server cannot rebuild
    // the nonce, and two identical requests would collide.
    return Err(MalformedOption)
  }
  let kid = if parsed.kid.length().to_int() == 0 {
    context.recipient_id
  } else {
    parsed.kid
  }
  let opened = @crypto.ccm_open(
    context.recipient_key,
    context.recipient_nonce(piv),
    additional_data(kid, piv),
    outer.payload(),
    8,
  )
  let plain = match opened {
    None => return Err(DecryptionFailed)
    Some(plain) => plain
  }
  let inner = match
    decode_inner(plain, outer.typ(), outer.message_id(), outer.token()) {
    Ok(inner) => inner
    Err(err) => return Err(err)
  }
  // The visible options of the outer message are the routing ones; the inner
  // message carries the rest, so the two sets are merged back together.
  let mut merged = inner
  for opt in outer.options() {
    if is_class_u(opt.number()) && opt.number() != OPT_OSCORE {
      merged = merged.add_option(opt)
    }
  }
  Ok({ message: merged, piv, kid, })
}

///|
/// Protect a response, reusing the nonce of the request.
///
/// This is the normal single-response case of RFC 8613 section 5.2: the response
/// carries no Partial IV and no identifier, so it saves four bytes and the
/// receiver reconstructs the nonce from its own request.
pub fn protect_response(
  context : SecurityContext,
  request : Secured,
  response : @wire.Message,
) -> Secured {
  let packet = @crypto.ccm_seal(
    context.sender_key,
    context.recipient_nonce(request.piv),
    additional_data(request.kid, request.piv),
    inner_plaintext(response),
    8,
  )
  let mut outer = @wire.Message::new(
    response.typ(),
    @wire.Code::changed(),
    response.message_id(),
    response.token(),
  )
  for opt in response.options() {
    if is_class_u(opt.number()) {
      outer = outer.add_option(opt)
    }
  }
  outer = outer.add_option(
    @wire.CoapOption::new(OPT_OSCORE, OscoreOption::empty().encode()),
  )
  { message: outer.with_payload(packet), piv: request.piv, kid: b"", }
}

///|
/// Protect a notification, minting a Partial IV of its own.
///
/// An observe notification is not a reply to a single request, so it cannot
/// reuse the request nonce: it needs a fresh one for every message.
pub fn protect_notification(
  context : SecurityContext,
  request : Secured,
  response : @wire.Message,
) -> Secured {
  let piv = context.next_piv()
  let packet = @crypto.ccm_seal(
    context.sender_key,
    context.sender_nonce(piv),
    additional_data(request.kid, request.piv),
    inner_plaintext(response),
    8,
  )
  let mut outer = @wire.Message::new(
    response.typ(),
    @wire.Code::changed(),
    response.message_id(),
    response.token(),
  )
  for opt in response.options() {
    if is_class_u(opt.number()) {
      outer = outer.add_option(opt)
    }
  }
  let option = OscoreOption::with_piv(piv)
  outer = outer.add_option(@wire.CoapOption::new(OPT_OSCORE, option.encode()))
  { message: outer.with_payload(packet), piv, kid: context.sender_id, }
}

///|
/// Open a protected response.  `request` is the `Secured` returned when the
/// request was protected or opened, because the response authenticates the
/// request's Partial IV and identifier.
pub fn unprotect_response(
  context : SecurityContext,
  request : Secured,
  outer : @wire.Message,
) -> Result[Secured, OscoreError] {
  let option = match outer.option(OPT_OSCORE) {
    None => return Err(MissingOption)
    Some(found) => found
  }
  let parsed = match OscoreOption::decode(option.value()) {
    None => return Err(MalformedOption)
    Some(parsed) => parsed
  }
  let nonce = if parsed.piv.length().to_int() == 0 {
    // No Partial IV: the peer reused the nonce of our request.
    context.sender_nonce(request.piv)
  } else {
    context.recipient_nonce(parsed.piv)
  }
  let opened = @crypto.ccm_open(
    context.recipient_key,
    nonce,
    additional_data(request.kid, request.piv),
    outer.payload(),
    8,
  )
  let plain = match opened {
    None => return Err(DecryptionFailed)
    Some(plain) => plain
  }
  let inner = match
    decode_inner(plain, outer.typ(), outer.message_id(), outer.token()) {
    Ok(inner) => inner
    Err(err) => return Err(err)
  }
  Ok({ message: inner, piv: parsed.piv, kid: parsed.kid, })
}
