///|
/// DTLS 1.2 (RFC 6347) with the same suite and the same pre-shared-key
/// handshake as the stream side, plus the four things a datagram transport
/// needs and a stream does not:
///
/// - every record carries an epoch and an explicit sequence number, so records
///   from the handshake keys and the application keys can be told apart;
/// - handshake messages carry their own sequence number and may be fragmented,
///   so a flight that does not fit one datagram still works;
/// - flights are retransmitted on a timer, because the transport drops things;
/// - a server may answer the first ClientHello with a stateless cookie, so a
///   spoofed source address cannot make it allocate state.
///
/// The association below is still sans-IO: `feed` takes a datagram and a
/// timestamp, `poll` returns the datagrams to send, and `tick` advances the
/// retransmission timer.  `packages/udp` supplies the socket and the clock.

///|
/// One record of a flight, remembered so it can be retransmitted with a fresh
/// record sequence number.
priv struct OutRecord {
  typ : Int32
  epoch : Int32
  payload : Bytes
}

///|
/// A partially reassembled handshake message.
priv struct Fragment {
  seq : Int32
  typ : Int32
  total : Int32
  data : Array[Byte]
  mut filled : Int32
}

///|
/// A sliding replay window over one epoch's record sequence numbers.
///
/// The window is 32 records wide: wide enough for any reordering a UDP path
/// produces in practice, and small enough that the bitmap is one machine word.
priv struct ReplayWindow {
  mut highest : Int64
  mut seen : Int32
}

///|
/// An empty window; the first record it accepts is sequence zero.
fn ReplayWindow::new() -> ReplayWindow {
  { highest: -1L, seen: 0, }
}

///|
/// Whether this sequence number is new, recording it if so.
fn ReplayWindow::accept(self : ReplayWindow, seq : Int64) -> Bool {
  if seq > self.highest {
    let shift = (seq - self.highest).to_int()
    if shift >= 32 {
      self.seen = 0
    } else {
      self.seen = self.seen << shift
    }
    self.seen = self.seen | 1
    self.highest = seq
    true
  } else {
    let behind = (self.highest - seq).to_int()
    if behind >= 32 {
      false
    } else if ((self.seen >> behind) & 1) == 1 {
      false
    } else {
      self.seen = self.seen | (1 << behind)
      true
    }
  }
}

///|
/// The six byte sequence counter at `from`, as an integer.
fn seq48(data : Bytes, from : Int32) -> Int64 {
  let mut value = 0L
  for i in 0..<6 {
    value = (value << 8) | data[from + i].to_int().to_int64()
  }
  value
}

///|
/// The thirteen byte DTLS record header: type, version, epoch, sequence, length.
fn dtls_record(
  typ : Int32,
  version : Int32,
  epoch : Int32,
  seq : Int64,
  payload : Bytes,
) -> Bytes {
  concat([
    Bytes::from_array([(typ & 0xFF).to_byte()]),
    be16(version),
    seq_bytes(epoch, seq),
    be16(payload.length()),
    payload,
  ])
}

///|
/// The twelve byte DTLS handshake header.  A message this implementation sends
/// is never fragmented, so the offset is zero and the fragment length equals
/// the message length; a received message is reassembled into this same shape
/// before it is hashed.
fn dtls_handshake(typ : Int32, seq : Int32, body : Bytes) -> Bytes {
  concat([
    Bytes::from_array([(typ & 0xFF).to_byte()]),
    be24(body.length()),
    be16(seq),
    be24(0),
    be24(body.length()),
    body,
  ])
}

///|
/// The stateless cookie a server puts in a HelloVerifyRequest: sixteen bytes of
/// HMAC over the peer's address and the client random, so the server can verify
/// the next ClientHello without remembering anything (RFC 6347 section 4.2.1).
fn cookie_for(secret : Bytes, peer_id : String, random : Bytes) -> Bytes {
  let mac = @crypto.hmac_sha256(secret, concat([@utf8.encode(peer_id), random]))
  slice(mac, 0, 16)
}

///|
/// One DTLS association with one peer.
///
/// A server creates one per peer address; a client owns exactly one.  Both use
/// the same state machine, because DTLS is symmetric apart from who speaks
/// first and who answers with a cookie.
struct DtlsAssociation {
  role : TlsRole
  psk : Bytes
  identity : Bytes
  random : Bytes
  peer_id : String
  secret : Bytes
  mut peer_random : Bytes
  mut master : Bytes
  mut keys : RecordKeys?
  mut read_key : AeadKey?
  mut write_key : AeadKey?
  mut wseq0 : Int64
  mut wseq1 : Int64
  mut replay1 : ReplayWindow
  mut transcript : Array[Byte]
  mut next_seq : Int32
  mut peer_seq : Int32
  mut hs_buf : Bytes
  fragments : Array[Fragment]
  mut flight : Array[OutRecord]
  mut flight_at : Int32
  mut flight_active : Bool
  mut retries : Int32
  mut outbox : Bytes
  mut app_queue : Array[Bytes]
  mut state : TlsState
  mut error : String
  mut ems : Bool
}

///|
/// The shared constructor.
fn DtlsAssociation::make(
  role : TlsRole,
  psk : Bytes,
  identity : Bytes,
  random : Bytes,
  peer_id : String,
  secret : Bytes,
) -> DtlsAssociation {
  let seed = if random.length() == 32 { random } else { @crypto.sha256(random) }
  {
    role,
    psk,
    identity,
    random: seed,
    peer_id,
    secret,
    peer_random: b"",
    master: b"",
    keys: None,
    read_key: None,
    write_key: None,
    wseq0: 0L,
    wseq1: 0L,
    replay1: ReplayWindow::new(),
    transcript: [],
    next_seq: 0,
    peer_seq: -1,
    hs_buf: b"",
    fragments: [],
    flight: [],
    flight_at: 0,
    flight_active: false,
    retries: 0,
    outbox: b"",
    app_queue: [],
    state: Handshaking,
    error: "",
    ems: false,
  }
}

///|
/// A client association.  `random` is the 32 byte client random, supplied by
/// the caller for the same reason as in `TlsSession::client`.
pub fn DtlsAssociation::client(
  psk : Bytes,
  identity : Bytes,
  random : Bytes,
  peer_id : String,
) -> DtlsAssociation {
  DtlsAssociation::make(TlsClient, psk, identity, random, peer_id, b"")
}

///|
/// A server association for one peer.  `secret` keys the stateless cookie and
/// is shared by every association a server holds.
pub fn DtlsAssociation::server(
  psk : Bytes,
  identity_hint : Bytes,
  random : Bytes,
  peer_id : String,
  secret : Bytes,
) -> DtlsAssociation {
  DtlsAssociation::make(TlsServer, psk, identity_hint, random, peer_id, secret)
}

///|
/// Where the association is in its life.
pub fn DtlsAssociation::state(self : DtlsAssociation) -> TlsState {
  self.state
}

///|
/// Whether application data can flow.
pub fn DtlsAssociation::is_established(self : DtlsAssociation) -> Bool {
  self.state == Established
}

///|
/// The reason the association failed, or the empty string.
pub fn DtlsAssociation::error(self : DtlsAssociation) -> String {
  self.error
}

///|
/// Take the datagrams the association wants sent.
pub fn DtlsAssociation::poll(self : DtlsAssociation) -> Bytes {
  let out = self.outbox
  self.outbox = b""
  out
}

///|
/// Take the plaintext the peer sent, one entry per record.
///
/// Records are kept apart rather than concatenated because one record carries
/// one CoAP message (RFC 7252 section 9.1), and joining two of them would
/// produce a byte string that is not a message at all.
pub fn DtlsAssociation::app_messages(self : DtlsAssociation) -> Array[Bytes] {
  let out = self.app_queue
  self.app_queue = []
  out
}

///|
/// Take the plaintext the peer sent as one byte string.
pub fn DtlsAssociation::app_data(self : DtlsAssociation) -> Bytes {
  let mut out = b""
  for part in self.app_queue {
    out = concat([out, part])
  }
  self.app_queue = []
  out
}

///|
/// Record a fatal protocol error; the first one wins.
fn DtlsAssociation::fail(self : DtlsAssociation, message : String) -> Unit {
  if self.state != Failed {
    self.state = Failed
    self.error = message
  }
}

///|
/// Send the opening flight: a client speaks, a server waits for the first
/// ClientHello to arrive.
pub fn DtlsAssociation::start(self : DtlsAssociation, now : Int32) -> Unit {
  if self.role == TlsClient &&
    self.state == Handshaking &&
    self.flight.length() == 0 {
    self.flight = []
    self.queue_handshake(
      HS_CLIENT_HELLO,
      client_hello(
        self.random,
        VERSION_DTLS_1_2,
        SUITE_PSK_AES_128_CCM_8,
        Some(b""),
        true,
      ),
    )
    self.emit_flight(now)
  }
}

///|
/// Append to the transcript the Finished check value is computed over.
fn DtlsAssociation::push_transcript(
  self : DtlsAssociation,
  raw : Bytes,
) -> Unit {
  let n = raw.length()
  for i in 0..<n {
    self.transcript.push(raw[i])
  }
}

///|
/// The running transcript hash.
fn DtlsAssociation::hash(self : DtlsAssociation) -> Bytes {
  @crypto.sha256(Bytes::from_array(self.transcript))
}

///|
/// Frame a handshake message with the next message sequence number, hash it,
/// and add it to the flight being assembled.
fn DtlsAssociation::queue_handshake(
  self : DtlsAssociation,
  typ : Int32,
  body : Bytes,
) -> Unit {
  let raw = dtls_handshake(typ, self.next_seq, body)
  self.next_seq = self.next_seq + 1
  self.push_transcript(raw)
  self.flight.push({ typ: RECORD_HANDSHAKE, epoch: 0, payload: raw, })
}

///|
/// Serialise the current flight into the outbox and arm the retransmission
/// timer.  Record sequence numbers advance on every emission, so a
/// retransmission is not mistaken for a replay; handshake sequence numbers do
/// not, so it is recognised as a retransmission.
fn DtlsAssociation::emit_flight(self : DtlsAssociation, now : Int32) -> Unit {
  let parts : Array[Bytes] = []
  for rec in self.flight {
    let seq = if rec.epoch == 0 { self.wseq0 } else { self.wseq1 }
    let body = if rec.epoch == 0 {
      rec.payload
    } else {
      match self.write_key {
        None => rec.payload
        Some(key) =>
          key.protect(rec.epoch, seq, rec.typ, VERSION_DTLS_1_2, rec.payload)
      }
    }
    if rec.epoch == 0 {
      self.wseq0 = self.wseq0 + 1L
    } else {
      self.wseq1 = self.wseq1 + 1L
    }
    parts.push(dtls_record(rec.typ, VERSION_DTLS_1_2, rec.epoch, seq, body))
  }
  self.outbox = concat([self.outbox, concat(parts)])
  self.flight_at = now
  self.flight_active = true
}

///|
/// Re-emit the last flight, used when the peer repeats a message we already
/// answered: its own copy of our answer evidently did not arrive.
fn DtlsAssociation::reemit_flight(self : DtlsAssociation, now : Int32) -> Unit {
  if self.flight.length() > 0 && self.flight_active {
    self.emit_flight(now)
  }
}

///|
/// Advance the retransmission timer.  The first retransmission is one second
/// after the flight was sent and each one doubles, which is RFC 6347 section
/// 4.2.4's schedule with the initial timeout the specification recommends.
pub fn DtlsAssociation::tick(self : DtlsAssociation, now : Int32) -> Unit {
  if self.state != Handshaking || !self.flight_active {
    return
  }
  let timeout = 1000 << self.retries
  if now - self.flight_at >= timeout {
    if self.retries >= 4 {
      self.flight_active = false
      self.fail("handshake timed out")
      return
    }
    self.retries = self.retries + 1
    self.emit_flight(now)
  }
}

///|
/// The number of milliseconds until the next retransmission, or `None` when
/// nothing is pending.  An event loop uses this to decide how long it may sleep.
pub fn DtlsAssociation::next_timeout(
  self : DtlsAssociation,
  now : Int32,
) -> Int32? {
  if self.state != Handshaking || !self.flight_active {
    return None
  }
  let timeout = 1000 << self.retries
  let elapsed = now - self.flight_at
  let left = timeout - elapsed
  Some(if left < 0 { 0 } else { left })
}

///|
/// Hand the association one received datagram.  A datagram may hold several
/// records; each is processed in turn.  Trailing bytes that do not form a whole
/// record are a protocol error, because DTLS has no way to reassemble across
/// datagrams.
pub fn DtlsAssociation::feed(
  self : DtlsAssociation,
  datagram : Bytes,
  now : Int32,
) -> Unit {
  let mut rest = datagram
  while rest.length() >= 13 {
    let typ = rest[0].to_int()
    let version = (rest[1].to_int() << 8) | rest[2].to_int()
    let epoch = (rest[3].to_int() << 8) | rest[4].to_int()
    let seq = seq48(rest, 5)
    let length = (rest[11].to_int() << 8) | rest[12].to_int()
    if rest.length() < 13 + length {
      self.fail("truncated datagram")
      return
    }
    let body = slice(rest, 13, 13 + length)
    rest = slice(rest, 13 + length, rest.length())
    self.handle_record(typ, version, epoch, seq, body, now)
    if self.state == Failed {
      return
    }
  }
}

///|
/// Process one record: check the replay window, decrypt if it is an application
/// epoch record, then dispatch on the content type.
fn DtlsAssociation::handle_record(
  self : DtlsAssociation,
  typ : Int32,
  version : Int32,
  epoch : Int32,
  seq : Int64,
  body : Bytes,
  now : Int32,
) -> Unit {
  if epoch > 0 {
    if !self.replay1.accept(seq) {
      return
    }
  }
  let mut plain = body
  if epoch > 0 {
    match self.read_key {
      None => {
        self.fail("encrypted record before any keys were derived")
        return
      }
      Some(key) =>
        match key.open(epoch, seq, typ, version, body) {
          None => {
            self.fail("record failed to authenticate")
            return
          }
          Some(data) => plain = data
        }
    }
  }
  if typ == RECORD_CHANGE_CIPHER_SPEC {
    if epoch != 0 || plain.length() != 1 || plain[0].to_int() != 1 {
      self.fail("malformed change_cipher_spec")
    } else {
      self.activate_read()
    }
  } else if typ == RECORD_HANDSHAKE {
    self.ingest_handshake(plain, now)
  } else if typ == RECORD_APPLICATION {
    if self.state == Established {
      self.app_queue.push(plain)
    }
  } else if typ == RECORD_ALERT {
    self.handle_alert(plain)
  }
}

///|
/// Split handshake-layer bytes into messages, reassembling fragments, and hand
/// each whole message to the state machine.
fn DtlsAssociation::ingest_handshake(
  self : DtlsAssociation,
  bytes : Bytes,
  now : Int32,
) -> Unit {
  self.hs_buf = concat([self.hs_buf, bytes])
  while self.hs_buf.length() >= 12 {
    let typ = self.hs_buf[0].to_int()
    let total = (self.hs_buf[1].to_int() << 16) |
      (self.hs_buf[2].to_int() << 8) |
      self.hs_buf[3].to_int()
    let seq = (self.hs_buf[4].to_int() << 8) | self.hs_buf[5].to_int()
    let offset = (self.hs_buf[6].to_int() << 16) |
      (self.hs_buf[7].to_int() << 8) |
      self.hs_buf[8].to_int()
    let frag_len = (self.hs_buf[9].to_int() << 16) |
      (self.hs_buf[10].to_int() << 8) |
      self.hs_buf[11].to_int()
    if self.hs_buf.length() < 12 + frag_len {
      return
    }
    let frag = slice(self.hs_buf, 12, 12 + frag_len)
    self.hs_buf = slice(self.hs_buf, 12 + frag_len, self.hs_buf.length())
    if offset == 0 && frag_len == total {
      self.deliver(typ, seq, frag, now)
    } else {
      self.collect(typ, seq, total, offset, frag, now)
    }
    if self.state == Failed {
      return
    }
  }
}

///|
/// Stash one fragment of a larger message and deliver the message when every
/// byte has arrived.
fn DtlsAssociation::collect(
  self : DtlsAssociation,
  typ : Int32,
  seq : Int32,
  total : Int32,
  offset : Int32,
  frag : Bytes,
  now : Int32,
) -> Unit {
  if total > MAX_HANDSHAKE {
    self.fail("handshake message larger than any real one")
    return
  }
  let mut at = -1
  for i in 0..<self.fragments.length() {
    if self.fragments[i].seq == seq {
      at = i
    }
  }
  let slot = if at >= 0 {
    at
  } else {
    let data : Array[Byte] = []
    for _ in 0..<total {
      data.push(b'\x00')
    }
    self.fragments.push({ seq, typ, total, data, filled: 0, })
    self.fragments.length() - 1
  }
  let entry = self.fragments[slot]
  for i in 0..<frag.length() {
    let at_byte = offset + i
    if at_byte < entry.total {
      entry.data[at_byte] = frag[i]
    }
  }
  entry.filled = entry.filled + frag.length()
  if entry.filled >= entry.total {
    let body = Bytes::from_array(entry.data)
    let typ = entry.typ
    let seq = entry.seq
    let _ = self.fragments.remove(slot)
    self.deliver(typ, seq, body, now)
  }
}

///|
/// Act on one whole handshake message, after dropping retransmissions.
///
/// A retransmitted message is not a protocol error, it is the peer telling us
/// our last flight did not arrive: the answer is to send that flight again,
/// without touching the transcript, which must contain each message once.
fn DtlsAssociation::deliver(
  self : DtlsAssociation,
  typ : Int32,
  seq : Int32,
  body : Bytes,
  now : Int32,
) -> Unit {
  if seq <= self.peer_seq {
    self.reemit_flight(now)
    return
  }
  self.peer_seq = seq
  let raw = dtls_handshake(typ, seq, body)
  match self.role {
    TlsClient => self.on_server_handshake(typ, body, raw, now)
    TlsServer => self.on_client_handshake(typ, body, raw, now)
  }
}

///|
/// The largest handshake message accepted, as a fragment total.  A DTLS record
/// cannot be larger than 64 KiB, so nothing legitimate comes near this; the
/// bound exists so a peer cannot make us allocate four gigabytes.
const MAX_HANDSHAKE : Int32 = 65536

///|
/// A client's view of the server's messages.
fn DtlsAssociation::on_server_handshake(
  self : DtlsAssociation,
  typ : Int32,
  body : Bytes,
  raw : Bytes,
  now : Int32,
) -> Unit {
  if typ == HS_HELLO_VERIFY_REQUEST {
    match parse_hello_verify_request(body) {
      None => self.fail("malformed HelloVerifyRequest")
      Some(cookie) => self.restart_with_cookie(cookie, now)
    }
  } else if typ == HS_SERVER_HELLO {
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
  } else if typ == HS_SERVER_HELLO_DONE {
    self.push_transcript(raw)
    self.client_flight(now)
  } else if typ == HS_FINISHED {
    self.on_finished(raw, body, now)
  } else if self.state == Handshaking {
    self.fail("unexpected handshake message during the handshake")
  }
}

///|
/// A server's view of the client's messages.
fn DtlsAssociation::on_client_handshake(
  self : DtlsAssociation,
  typ : Int32,
  body : Bytes,
  raw : Bytes,
  now : Int32,
) -> Unit {
  if typ == HS_CLIENT_HELLO {
    match parse_client_hello(body, true) {
      None => self.fail("malformed ClientHello")
      Some(info) => {
        if !offers(info.suites, SUITE_PSK_AES_128_CCM_8) {
          self.fail("no shared cipher suite")
          return
        }
        let expected = cookie_for(self.secret, self.peer_id, info.random)
        if info.cookie != expected {
          self.challenge(expected, now)
          return
        }
        self.peer_random = info.random
        self.ems = info.extended_master_secret
        self.push_transcript(raw)
        self.server_flight(now)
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
    self.on_finished(raw, body, now)
  } else if self.state == Handshaking {
    self.fail("unexpected handshake message during the handshake")
  }
}

///|
/// Answer a ClientHello that carries no cookie, or a stale one, with a
/// HelloVerifyRequest.  Nothing is remembered between the two hellos: the
/// cookie is the memory, which is the whole point of the exchange.
fn DtlsAssociation::challenge(
  self : DtlsAssociation,
  cookie : Bytes,
  now : Int32,
) -> Unit {
  self.transcript = []
  self.flight = []
  let raw = dtls_handshake(
    HS_HELLO_VERIFY_REQUEST,
    0,
    hello_verify_request(cookie),
  )
  self.next_seq = 1
  self.flight.push({ typ: RECORD_HANDSHAKE, epoch: 0, payload: raw, })
  self.emit_flight(now)
  self.retries = 0
}

///|
/// The client's half of the cookie exchange: restart the handshake with the
/// cookie in the ClientHello and a fresh message sequence number.  The first
/// ClientHello and the HelloVerifyRequest are not part of the transcript; the
/// handshake effectively begins again.
fn DtlsAssociation::restart_with_cookie(
  self : DtlsAssociation,
  cookie : Bytes,
  now : Int32,
) -> Unit {
  self.transcript = []
  self.flight = []
  self.queue_handshake(
    HS_CLIENT_HELLO,
    client_hello(
      self.random,
      VERSION_DTLS_1_2,
      SUITE_PSK_AES_128_CCM_8,
      Some(cookie),
      true,
    ),
  )
  self.emit_flight(now)
  self.retries = 0
}

///|
/// The server's first real flight: ServerHello, an identity hint if one is
/// configured, and ServerHelloDone.
fn DtlsAssociation::server_flight(self : DtlsAssociation, now : Int32) -> Unit {
  self.flight = []
  self.queue_handshake(
    HS_SERVER_HELLO,
    server_hello(
      self.random,
      VERSION_DTLS_1_2,
      SUITE_PSK_AES_128_CCM_8,
      self.ems,
    ),
  )
  if self.identity.length() > 0 {
    self.queue_handshake(
      HS_SERVER_KEY_EXCHANGE,
      server_key_exchange(self.identity),
    )
  }
  self.queue_handshake(HS_SERVER_HELLO_DONE, b"")
  self.emit_flight(now)
  self.retries = 0
}

///|
/// The client's flight: ClientKeyExchange, ChangeCipherSpec, Finished.
fn DtlsAssociation::client_flight(self : DtlsAssociation, now : Int32) -> Unit {
  self.flight = []
  self.queue_handshake(
    HS_CLIENT_KEY_EXCHANGE,
    client_key_exchange(self.identity),
  )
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
  self.flight.push({
    typ: RECORD_CHANGE_CIPHER_SPEC,
    epoch: 0,
    payload: change_cipher_spec(),
  })
  self.activate_write()
  let check = verify_data(self.master, "client finished", self.hash())
  let raw = dtls_handshake(HS_FINISHED, self.next_seq, check)
  self.next_seq = self.next_seq + 1
  self.push_transcript(raw)
  self.flight.push({ typ: RECORD_HANDSHAKE, epoch: 1, payload: raw, })
  self.emit_flight(now)
  self.retries = 0
}

///|
/// Derive the key block and remember it.
fn DtlsAssociation::install_keys(self : DtlsAssociation) -> Unit {
  let client_random = client_random_of(self.role, self.random, self.peer_random)
  let server_random = server_random_of(self.role, self.random, self.peer_random)
  let block = key_block(self.master, client_random, server_random)
  self.keys = Some(RecordKeys::from_key_block(block))
}

///|
/// Switch the read direction to the peer's keys, which happens when its
/// ChangeCipherSpec arrives.  The application epoch starts at sequence zero.
fn DtlsAssociation::activate_read(self : DtlsAssociation) -> Unit {
  match self.keys {
    None => self.fail("change_cipher_spec before any keys were derived")
    Some(keys) => {
      self.read_key = Some(
        match self.role {
          TlsClient => AeadKey::new(keys.server_key, keys.server_iv)
          TlsServer => AeadKey::new(keys.client_key, keys.client_iv)
        },
      )
      self.replay1 = ReplayWindow::new()
    }
  }
}

///|
/// Switch the write direction to this side's keys.
fn DtlsAssociation::activate_write(self : DtlsAssociation) -> Unit {
  match self.keys {
    None => self.fail("change_cipher_spec before any keys were derived")
    Some(keys) => {
      self.write_key = Some(
        match self.role {
          TlsClient => AeadKey::new(keys.client_key, keys.client_iv)
          TlsServer => AeadKey::new(keys.server_key, keys.server_iv)
        },
      )
      self.wseq1 = 0L
    }
  }
}

///|
/// Verify the peer's Finished and continue: a client is done, a server answers
/// with its own ChangeCipherSpec and Finished.
fn DtlsAssociation::on_finished(
  self : DtlsAssociation,
  raw : Bytes,
  body : Bytes,
  now : Int32,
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
    self.flight_active = false
  } else {
    self.flight = []
    self.flight.push({
      typ: RECORD_CHANGE_CIPHER_SPEC,
      epoch: 0,
      payload: change_cipher_spec(),
    })
    self.activate_write()
    let check = verify_data(self.master, "server finished", self.hash())
    let reply = dtls_handshake(HS_FINISHED, self.next_seq, check)
    self.next_seq = self.next_seq + 1
    self.push_transcript(reply)
    self.flight.push({ typ: RECORD_HANDSHAKE, epoch: 1, payload: reply, })
    self.emit_flight(now)
    self.flight_active = false
    self.state = Established
  }
}

///|
/// Encrypt and queue one application record.  Returns false before the
/// handshake finishes.
pub fn DtlsAssociation::send_app(self : DtlsAssociation, data : Bytes) -> Bool {
  if self.state != Established {
    return false
  }
  let seq = self.wseq1
  self.wseq1 = self.wseq1 + 1L
  let body = match self.write_key {
    None => data
    Some(key) => key.protect(1, seq, RECORD_APPLICATION, VERSION_DTLS_1_2, data)
  }
  self.outbox = concat([
    self.outbox,
    dtls_record(RECORD_APPLICATION, VERSION_DTLS_1_2, 1, seq, body),
  ])
  true
}

///|
/// Queue a close_notify alert in the application epoch.
pub fn DtlsAssociation::close(self : DtlsAssociation) -> Unit {
  if self.state == Established {
    let seq = self.wseq1
    self.wseq1 = self.wseq1 + 1L
    let payload = Bytes::from_array([b'\x01', b'\x00'])
    let body = match self.write_key {
      None => payload
      Some(key) => key.protect(1, seq, RECORD_ALERT, VERSION_DTLS_1_2, payload)
    }
    self.outbox = concat([
      self.outbox,
      dtls_record(RECORD_ALERT, VERSION_DTLS_1_2, 1, seq, body),
    ])
    self.state = Closed
  }
}

///|
/// One alert record.
fn DtlsAssociation::handle_alert(
  self : DtlsAssociation,
  payload : Bytes,
) -> Unit {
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
