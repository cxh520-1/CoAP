///|
/// Handshake message codecs (RFC 5246 section 7.4), restricted to what a
/// pre-shared-key handshake exchanges.
///
/// Each encoder returns a body; the four byte TLS handshake header or the
/// twelve byte DTLS one is added by whichever session drives the handshake,
/// because those headers carry a sequence number and a fragment offset that
/// belong to the transport.  Each parser consumes a body and answers `None` for
/// anything it cannot make sense of.

///|
pub const HS_CLIENT_HELLO : Int32 = 1

///|
pub const HS_SERVER_HELLO : Int32 = 2

///|
pub const HS_HELLO_VERIFY_REQUEST : Int32 = 3

///|
pub const HS_NEW_SESSION_TICKET : Int32 = 4

///|
pub const HS_SERVER_KEY_EXCHANGE : Int32 = 12

///|
pub const HS_SERVER_HELLO_DONE : Int32 = 14

///|
pub const HS_CLIENT_KEY_EXCHANGE : Int32 = 16

///|
pub const HS_FINISHED : Int32 = 20

///|
/// The extended master secret extension (RFC 7627).
pub const EXT_EXTENDED_MASTER_SECRET : Int32 = 0x0017

///|
/// The renegotiation_info extension (RFC 5746).
pub const EXT_RENEGOTIATION_INFO : Int32 = 0xFF01

///|
/// An empty renegotiation_info extension.
///
/// RFC 5746 asks every client to signal support for secure renegotiation, either
/// as this extension or as the `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` cipher suite,
/// and asks a server to echo it.  This implementation never renegotiates, so the
/// body is always the empty `renegotiated_connection` of a first handshake --
/// but OpenSSL refuses to talk to a peer that stays silent, and the extension
/// costs five bytes, so it is always sent.
fn renegotiation_info() -> Bytes {
  concat([be16(EXT_RENEGOTIATION_INFO), be16(1), Bytes::from_array([b'\x00'])])
}

///|
/// The extension block of a hello: always the renegotiation signal, plus the
/// extended master secret when it is being used.
fn hello_extensions(ems : Bool) -> Bytes {
  let parts = [renegotiation_info()]
  if ems {
    parts.push(concat([be16(EXT_EXTENDED_MASTER_SECRET), be16(0)]))
  }
  concat(parts)
}

///|
/// What a ClientHello tells us that the handshake needs.
priv struct ClientHelloInfo {
  random : Bytes
  cookie : Bytes
  suites : Array[Int32]
  extended_master_secret : Bool
}

///|
/// What a ServerHello tells us that the handshake needs.
priv struct ServerHelloInfo {
  random : Bytes
  suite : Int32
  extended_master_secret : Bool
}

///|
/// Whether a list of cipher suites contains `suite`.
fn offers(suites : Array[Int32], suite : Int32) -> Bool {
  let mut found = false
  for candidate in suites {
    if candidate == suite {
      found = true
    }
  }
  found
}

///|
/// A ClientHello body.  `cookie` is `None` for TLS and `Some(empty)` for a
/// first DTLS ClientHello: DTLS inserts a one byte cookie length between the
/// session id and the cipher suites, and an absent field is not the same as an
/// empty one.
///
/// `version` is the version inside the hello, which is not the version of the
/// record that carries it: TLS 1.2 and DTLS 1.2 share the handshake layout but
/// write different numbers here, and a peer that reads TLS 1.2 in a DTLS hello
/// (or the reverse) will refuse to negotiate.
fn client_hello(
  random : Bytes,
  version : Int32,
  suite : Int32,
  cookie : Bytes?,
  ems : Bool,
) -> Bytes {
  let parts : Array[Bytes] = [be16(version), random, vec8(b"")]
  match cookie {
    Some(value) => parts.push(vec8(value))
    None => ()
  }
  parts.push(vec16(be16(suite)))
  parts.push(vec8(Bytes::from_array([b'\x00'])))
  parts.push(vec16(hello_extensions(ems)))
  concat(parts)
}

///|
/// Parse a ClientHello body.
fn parse_client_hello(body : Bytes, datagram : Bool) -> ClientHelloInfo? {
  let r = Reader::new(body)
  let _version = r.u16()
  let random = r.bytes(32)
  let _session_id = r.vec8()
  let cookie = if datagram { r.vec8() } else { b"" }
  let raw_suites = r.vec16()
  let suites : Array[Int32] = []
  let sr = Reader::new(raw_suites)
  while sr.remaining() >= 2 {
    suites.push(sr.u16())
  }
  let _compression = r.vec8()
  let mut ems = false
  if r.remaining() >= 2 {
    let raw_extensions = r.vec16()
    let er = Reader::new(raw_extensions)
    while er.remaining() >= 4 {
      let kind = er.u16()
      let length = er.u16()
      if kind == EXT_EXTENDED_MASTER_SECRET {
        ems = true
      }
      let _ = er.bytes(length)
    }
  }
  if r.ok {
    Some({ random, cookie, suites, extended_master_secret: ems, })
  } else {
    None
  }
}

///|
/// A ServerHello body, with an empty session id: this implementation never
/// resumes a session, so there is nothing to echo.
fn server_hello(
  random : Bytes,
  version : Int32,
  suite : Int32,
  ems : Bool,
) -> Bytes {
  concat([
    be16(version),
    random,
    vec8(b""),
    be16(suite),
    Bytes::from_array([b'\x00']),
    vec16(hello_extensions(ems)),
  ])
}

///|
/// Parse a ServerHello body.  The extension block is optional in old servers,
/// so its absence is not an error.
fn parse_server_hello(body : Bytes) -> ServerHelloInfo? {
  let r = Reader::new(body)
  let _version = r.u16()
  let random = r.bytes(32)
  let _session_id = r.vec8()
  let suite = r.u16()
  let _compression = r.u8()
  let mut ems = false
  if r.remaining() >= 2 {
    let raw_extensions = r.vec16()
    let er = Reader::new(raw_extensions)
    while er.remaining() >= 4 {
      let kind = er.u16()
      let length = er.u16()
      if kind == EXT_EXTENDED_MASTER_SECRET {
        ems = true
      }
      let _ = er.bytes(length)
    }
  }
  if r.ok {
    Some({ random, suite, extended_master_secret: ems, })
  } else {
    None
  }
}

///|
/// A HelloVerifyRequest body (RFC 6347 section 4.2.1): the version the server
/// would negotiate, then the cookie the client must echo.
fn hello_verify_request(cookie : Bytes) -> Bytes {
  concat([be16(VERSION_DTLS_1_0), vec8(cookie)])
}

///|
/// Parse a HelloVerifyRequest body, returning the cookie.
fn parse_hello_verify_request(body : Bytes) -> Bytes? {
  let r = Reader::new(body)
  let _version = r.u16()
  let cookie = r.vec8()
  if r.ok {
    Some(cookie)
  } else {
    None
  }
}

///|
/// A ServerKeyExchange body for a PSK suite: just the identity hint, which may
/// be empty.
fn server_key_exchange(hint : Bytes) -> Bytes {
  vec16(hint)
}

///|
/// Parse a PSK ServerKeyExchange body.
fn parse_server_key_exchange(body : Bytes) -> Bytes? {
  let r = Reader::new(body)
  let hint = r.vec16()
  if r.ok {
    Some(hint)
  } else {
    None
  }
}

///|
/// A ClientKeyExchange body for a PSK suite: the identity, which the server
/// uses to look up the key.
fn client_key_exchange(identity : Bytes) -> Bytes {
  vec16(identity)
}

///|
/// Parse a PSK ClientKeyExchange body.
fn parse_client_key_exchange(body : Bytes) -> Bytes? {
  let r = Reader::new(body)
  let identity = r.vec16()
  if r.ok {
    Some(identity)
  } else {
    None
  }
}

///|
/// The body of a Finished message is the check value itself.
fn parse_finished(body : Bytes) -> Bytes {
  body
}

///|
/// The payload of a ChangeCipherSpec record: a single byte, value one.
fn change_cipher_spec() -> Bytes {
  Bytes::from_array([b'\x01'])
}

///|
/// Add the four byte TLS handshake header (type, three byte length).
fn tls_handshake(typ : Int32, body : Bytes) -> Bytes {
  concat([
    Bytes::from_array([(typ & 0xFF).to_byte()]),
    be24(body.length()),
    body,
  ])
}
