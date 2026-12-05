///|
/// A TLS 1.2 session over a byte stream, driven by pushing bytes in and pulling
/// bytes out.
///
/// This is the same sans-IO split as the rest of the repository: the session
/// never touches a socket and never reads a clock.  `feed` consumes whatever
/// arrived, `poll` returns whatever must be written, and `app_data` returns the
/// plaintext that came out.  The socket glue lives in `packages/tcp`.
///
/// One cipher suite and one handshake are implemented,
/// `TLS_PSK_WITH_AES_128_CCM_8` (RFC 6655) with a pre-shared key: no
/// certificates, no Diffie-Hellman, no session resumption.  That is the profile
/// CoAP deployments use for provisioning (RFC 7252 section 9.1.3), and it is the
/// one that can be built out of `packages/crypto` without reimplementing public
/// key cryptography -- which is exactly why the scope stops here rather than
/// pretending otherwise.

///|
/// Which side of the handshake this session plays.
#derive(Eq, Debug)
pub(all) enum TlsRole {
  TlsClient
  TlsServer
}

///|
/// Where the session is in its life.
#derive(Eq, Debug)
pub(all) enum TlsState {
  Handshaking
  Established
  Closed
  Failed
}

///|
/// The live state of one TLS connection.
struct TlsSession {
  role : TlsRole
  psk : Bytes
  identity : Bytes
  random : Bytes
  mut peer_random : Bytes
  mut master : Bytes
  mut keys : RecordKeys?
  mut read_key : AeadKey?
  mut write_key : AeadKey?
  mut read_seq : Int64
  mut write_seq : Int64
  transcript : Array[Byte]
  mut inbox : Bytes
  mut hs_buf : Bytes
  mut outbox : Bytes
  mut app_in : Bytes
  mut state : TlsState
  mut error : String
  mut ems : Bool
}

///|
/// The shared constructor.  A random that is not 32 bytes is folded to 32 with
/// SHA-256 rather than rejected: the field is opaque on the wire, and a short
/// value is a caller mistake that should not become a malformed hello.
fn TlsSession::make(
  role : TlsRole,
  psk : Bytes,
  identity : Bytes,
  random : Bytes,
) -> TlsSession {
  let seed = if random.length() == 32 { random } else { @crypto.sha256(random) }
  {
    role,
    psk,
    identity,
    random: seed,
    peer_random: b"",
    master: b"",
    keys: None,
    read_key: None,
    write_key: None,
    read_seq: 0L,
    write_seq: 0L,
    transcript: [],
    inbox: b"",
    hs_buf: b"",
    outbox: b"",
    app_in: b"",
    state: Handshaking,
    error: "",
    ems: false,
  }
}

///|
/// A client session.
///
/// `random` must be 32 unpredictable bytes.  This package owns no entropy
/// source -- it has no clock and no socket -- so the bytes come from the
/// caller; `packages/tcp` passes a seed that its caller supplies.
pub fn TlsSession::client(
  psk : Bytes,
  identity : Bytes,
  random : Bytes,
) -> TlsSession {
  TlsSession::make(TlsClient, psk, identity, random)
}

///|
/// A server session.  `identity_hint` is echoed in the ServerKeyExchange and
/// may be empty, which tells the client to just pick its identity.
pub fn TlsSession::server(
  psk : Bytes,
  identity_hint : Bytes,
  random : Bytes,
) -> TlsSession {
  TlsSession::make(TlsServer, psk, identity_hint, random)
}

///|
/// Queue the opening flight.  A client sends its ClientHello; a server waits.
pub fn TlsSession::start(self : TlsSession) -> Unit {
  if self.role == TlsClient &&
    self.state == Handshaking &&
    self.outbox.length() == 0 {
    self.send_handshake(
      HS_CLIENT_HELLO,
      client_hello(
        self.random,
        VERSION_TLS_1_2,
        SUITE_PSK_AES_128_CCM_8,
        None,
        true,
      ),
    )
  }
}

///|
/// Hand the session bytes that arrived from the peer.
pub fn TlsSession::feed(self : TlsSession, data : Bytes) -> Unit {
  self.inbox = concat([self.inbox, data])
  self.process()
}

///|
/// Take everything the session wants written, in order.
pub fn TlsSession::poll(self : TlsSession) -> Bytes {
  let out = self.outbox
  self.outbox = b""
  out
}

///|
/// Take the plaintext the peer sent.  Records that arrive out of order are
/// impossible here: TCP delivers them in order, and a gap is a protocol error.
pub fn TlsSession::app_data(self : TlsSession) -> Bytes {
  let out = self.app_in
  self.app_in = b""
  out
}

///|
/// Encrypt and queue one application record.  Returns false if the handshake
/// has not finished yet.
pub fn TlsSession::send_app(self : TlsSession, data : Bytes) -> Bool {
  if self.state != Established {
    return false
  }
  self.queue_record(RECORD_APPLICATION, data)
  true
}

///|
/// Queue a close_notify alert.  Sending is all this does; the socket layer
/// closes the connection once the bytes are out.
pub fn TlsSession::close(self : TlsSession) -> Unit {
  if self.state == Established {
    self.queue_record(RECORD_ALERT, Bytes::from_array([b'\x01', b'\x00']))
    self.state = Closed
  }
}

///|
/// Where the session is in its life.
pub fn TlsSession::state(self : TlsSession) -> TlsState {
  self.state
}

///|
/// Whether application data can flow.
pub fn TlsSession::is_established(self : TlsSession) -> Bool {
  self.state == Established
}

///|
/// The reason the session failed, or the empty string.
pub fn TlsSession::error(self : TlsSession) -> String {
  self.error
}

///|
/// Record a fatal protocol error.  The first one wins, because every later
/// symptom is a consequence of it.
fn TlsSession::fail(self : TlsSession, message : String) -> Unit {
  if self.state != Failed {
    self.state = Failed
    self.error = message
  }
}

///|
/// Append a handshake message, header included, to the transcript the Finished
/// check value is computed over.
fn TlsSession::push_transcript(self : TlsSession, raw : Bytes) -> Unit {
  let n = raw.length()
  for i in 0..<n {
    self.transcript.push(raw[i])
  }
}

///|
/// The running transcript hash.
fn TlsSession::hash(self : TlsSession) -> Bytes {
  @crypto.sha256(Bytes::from_array(self.transcript))
}

///|
/// Frame a handshake message, hash it, and queue it.
fn TlsSession::send_handshake(
  self : TlsSession,
  typ : Int32,
  body : Bytes,
) -> Unit {
  let raw = tls_handshake(typ, body)
  self.push_transcript(raw)
  self.queue_record(RECORD_HANDSHAKE, raw)
}

///|
/// Frame and queue one record, encrypting it if a write key is active.
fn TlsSession::queue_record(
  self : TlsSession,
  typ : Int32,
  payload : Bytes,
) -> Unit {
  match self.write_key {
    None =>
      self.outbox = concat([
        self.outbox,
        tls_record(typ, VERSION_TLS_1_2, payload),
      ])
    Some(key) => {
      let body = key.protect(0, self.write_seq, typ, VERSION_TLS_1_2, payload)
      self.write_seq = self.write_seq + 1L
      self.outbox = concat([self.outbox, tls_record(typ, VERSION_TLS_1_2, body)])
    }
  }
}

///|
/// The client's hello random, whichever side of the handshake this is.
///
/// The key schedule always names the randoms by role, never by who is speaking,
/// so the server has to pass its peer's value first.  Getting this backwards is
/// invisible while the extended master secret is in use -- that derivation does
/// not touch the randoms -- and then every record fails to authenticate.
fn client_random_of(role : TlsRole, own : Bytes, peer : Bytes) -> Bytes {
  if role == TlsClient {
    own
  } else {
    peer
  }
}

///|
/// The server's hello random, whichever side of the handshake this is.
fn server_random_of(role : TlsRole, own : Bytes, peer : Bytes) -> Bytes {
  if role == TlsClient {
    peer
  } else {
    own
  }
}

///|
/// Derive the key block from the master secret and the two hellos.
fn TlsSession::install_keys(self : TlsSession) -> Unit {
  let client_random = client_random_of(self.role, self.random, self.peer_random)
  let server_random = server_random_of(self.role, self.random, self.peer_random)
  let block = key_block(self.master, client_random, server_random)
  self.keys = Some(RecordKeys::from_key_block(block))
}

///|
/// Switch the read direction to the peer's write key, which happens when its
/// ChangeCipherSpec arrives.
fn TlsSession::activate_read(self : TlsSession) -> Unit {
  match self.keys {
    None => self.fail("change_cipher_spec before any keys were derived")
    Some(keys) => {
      self.read_key = Some(
        match self.role {
          TlsClient => AeadKey::new(keys.server_key, keys.server_iv)
          TlsServer => AeadKey::new(keys.client_key, keys.client_iv)
        },
      )
      self.read_seq = 0L
    }
  }
}

///|
/// Switch the write direction to this side's key, which happens when its own
/// ChangeCipherSpec is queued.
fn TlsSession::activate_write(self : TlsSession) -> Unit {
  match self.keys {
    None => self.fail("change_cipher_spec before any keys were derived")
    Some(keys) => {
      self.write_key = Some(
        match self.role {
          TlsClient => AeadKey::new(keys.client_key, keys.client_iv)
          TlsServer => AeadKey::new(keys.server_key, keys.server_iv)
        },
      )
      self.write_seq = 0L
    }
  }
}

///|
/// Drain whole records out of the input buffer.
fn TlsSession::process(self : TlsSession) -> Unit {
  while self.inbox.length() >= 5 {
    let typ = self.inbox[0].to_int()
    let version = (self.inbox[1].to_int() << 8) | self.inbox[2].to_int()
    let length = (self.inbox[3].to_int() << 8) | self.inbox[4].to_int()
    if self.inbox.length() < 5 + length {
      return
    }
    let payload = slice(self.inbox, 5, 5 + length)
    self.inbox = slice(self.inbox, 5 + length, self.inbox.length())
    self.handle_record(typ, version, payload)
    if self.state == Failed {
      return
    }
  }
}

///|
/// Decrypt one record if the read key is active, then dispatch on its type.
fn TlsSession::handle_record(
  self : TlsSession,
  typ : Int32,
  version : Int32,
  payload : Bytes,
) -> Unit {
  if typ == RECORD_CHANGE_CIPHER_SPEC {
    if payload.length() == 1 && payload[0].to_int() == 1 {
      self.activate_read()
    } else {
      self.fail("malformed change_cipher_spec")
    }
    return
  }
  let mut plain = payload
  match self.read_key {
    None => ()
    Some(key) =>
      match key.open(0, self.read_seq, typ, version, payload) {
        None => {
          self.fail("record failed to authenticate")
          return
        }
        Some(data) => {
          self.read_seq = self.read_seq + 1L
          plain = data
        }
      }
  }
  if typ == RECORD_HANDSHAKE {
    self.hs_buf = concat([self.hs_buf, plain])
    self.drain_handshake()
  } else if typ == RECORD_APPLICATION {
    self.app_in = concat([self.app_in, plain])
  } else if typ == RECORD_ALERT {
    self.handle_alert(plain)
  }
}

///|
/// Take whole handshake messages out of the handshake buffer.  A message may
/// span several records, so the buffer is allowed to hold a partial one.
fn TlsSession::drain_handshake(self : TlsSession) -> Unit {
  while self.hs_buf.length() >= 4 {
    let typ = self.hs_buf[0].to_int()
    let length = (self.hs_buf[1].to_int() << 16) |
      (self.hs_buf[2].to_int() << 8) |
      self.hs_buf[3].to_int()
    if self.hs_buf.length() < 4 + length {
      return
    }
    let raw = slice(self.hs_buf, 0, 4 + length)
    let body = slice(self.hs_buf, 4, 4 + length)
    self.hs_buf = slice(self.hs_buf, 4 + length, self.hs_buf.length())
    self.on_handshake(typ, body, raw)
    if self.state == Failed {
      return
    }
  }
}

///|
/// React to one complete handshake message.  Messages a peer sends after the
/// handshake are dropped rather than treated as errors: the transcript is
/// closed by then and nothing in this profile needs them.
fn TlsSession::on_handshake(
  self : TlsSession,
  typ : Int32,
  body : Bytes,
  raw : Bytes,
) -> Unit {
  match self.role {
    TlsClient => self.on_server_handshake(typ, body, raw)
    TlsServer => self.on_client_handshake(typ, body, raw)
  }
}

///|
/// A client's view of the server's messages.
fn TlsSession::on_server_handshake(
  self : TlsSession,
  typ : Int32,
  body : Bytes,
  raw : Bytes,
) -> Unit {
  if typ == HS_SERVER_HELLO {
    match parse_server_hello(body) {
      None => self.fail("malformed ServerHello")
      Some(info) => {
        if info.suite != SUITE_PSK_AES_128_CCM_8 {
          self.fail("server chose a suite that was not offered")
          return
        }
        self.peer_random = info.random
        self.ems = info.extended_master_secret
        self.push_transcript(raw)
      }
    }
  } else if typ == HS_SERVER_KEY_EXCHANGE {
    match parse_server_key_exchange(body) {
      None => self.fail("malformed ServerKeyExchange")
      Some(_hint) => self.push_transcript(raw)
    }
  } else if typ == HS_NEW_SESSION_TICKET {
    self.push_transcript(raw)
  } else if typ == HS_SERVER_HELLO_DONE {
    self.push_transcript(raw)
    self.client_flight()
  } else if typ == HS_FINISHED {
    self.on_finished(raw, body)
  } else if self.state == Handshaking {
    self.fail("unexpected handshake message during the handshake")
  }
}

///|
/// A server's view of the client's messages.
fn TlsSession::on_client_handshake(
  self : TlsSession,
  typ : Int32,
  body : Bytes,
  raw : Bytes,
) -> Unit {
  if typ == HS_CLIENT_HELLO {
    match parse_client_hello(body, false) {
      None => self.fail("malformed ClientHello")
      Some(info) => {
        if !offers(info.suites, SUITE_PSK_AES_128_CCM_8) {
          self.fail("no shared cipher suite")
          return
        }
        self.peer_random = info.random
        self.ems = info.extended_master_secret
        self.push_transcript(raw)
        self.server_flight()
      }
    }
  } else if typ == HS_CLIENT_KEY_EXCHANGE {
    match parse_client_key_exchange(body) {
      None => self.fail("malformed ClientKeyExchange")
      Some(_identity) => {
        self.push_transcript(raw)
        let premaster = premaster_secret(self.psk)
        self.master = if self.ems {
          extended_master_secret(premaster, self.hash())
        } else {
          master_secret(
            premaster,
            client_random_of(self.role, self.random, self.peer_random),
            server_random_of(self.role, self.random, self.peer_random),
          )
        }
        self.install_keys()
      }
    }
  } else if typ == HS_FINISHED {
    self.on_finished(raw, body)
  } else if self.state == Handshaking {
    self.fail("unexpected handshake message during the handshake")
  }
}

///|
/// The server's first flight: ServerHello, an empty identity hint, done.
fn TlsSession::server_flight(self : TlsSession) -> Unit {
  self.send_handshake(
    HS_SERVER_HELLO,
    server_hello(
      self.random,
      VERSION_TLS_1_2,
      SUITE_PSK_AES_128_CCM_8,
      self.ems,
    ),
  )
  if self.identity.length() > 0 {
    self.send_handshake(
      HS_SERVER_KEY_EXCHANGE,
      server_key_exchange(self.identity),
    )
  }
  self.send_handshake(HS_SERVER_HELLO_DONE, b"")
}

///|
/// The client's flight: ClientKeyExchange, ChangeCipherSpec, Finished.
///
/// The master secret is derived after the ClientKeyExchange is in the
/// transcript, because that is where the extended master secret's session hash
/// stops (RFC 7627 section 4).
fn TlsSession::client_flight(self : TlsSession) -> Unit {
  let raw = tls_handshake(
    HS_CLIENT_KEY_EXCHANGE,
    client_key_exchange(self.identity),
  )
  self.push_transcript(raw)
  self.queue_record(RECORD_HANDSHAKE, raw)
  let premaster = premaster_secret(self.psk)
  self.master = if self.ems {
    extended_master_secret(premaster, self.hash())
  } else {
    master_secret(
      premaster,
      client_random_of(self.role, self.random, self.peer_random),
      server_random_of(self.role, self.random, self.peer_random),
    )
  }
  self.install_keys()
  self.queue_record(RECORD_CHANGE_CIPHER_SPEC, change_cipher_spec())
  self.activate_write()
  let check = verify_data(self.master, "client finished", self.hash())
  self.send_handshake(HS_FINISHED, check)
}

///|
/// Verify the peer's Finished against the transcript so far, then react: a
/// client is done, a server answers with its own ChangeCipherSpec and Finished.
///
/// The peer's message is added to the transcript only after the check, because
/// the check value covers everything before the Finished it is inside.
fn TlsSession::on_finished(
  self : TlsSession,
  raw : Bytes,
  body : Bytes,
) -> Unit {
  let label = if self.role == TlsClient {
    "server finished"
  } else {
    "client finished"
  }
  let expected = verify_data(self.master, label, self.hash())
  if parse_finished(body) != expected {
    self.fail("Finished does not verify")
    return
  }
  self.push_transcript(raw)
  if self.role == TlsClient {
    self.state = Established
  } else {
    self.queue_record(RECORD_CHANGE_CIPHER_SPEC, change_cipher_spec())
    self.activate_write()
    let check = verify_data(self.master, "server finished", self.hash())
    self.send_handshake(HS_FINISHED, check)
    self.state = Established
  }
}

///|
/// One alert record.
fn TlsSession::handle_alert(self : TlsSession, payload : Bytes) -> Unit {
  if payload.length() < 2 {
    self.fail("truncated alert")
    return
  }
  let description = payload[1].to_int()
  if description == 0 {
    self.state = Closed
  } else {
    self.fail("peer alert \{description}")
  }
}
