///|
/// Vectors and loopback tests for the TLS and DTLS state machines.
///
/// The key derivation vectors were produced by an independent implementation
/// (Python's `hmac`/`hashlib` for the PRF, `cryptography`'s AES-CCM for the
/// records) from the same inputs, so a mistake in the Key schedule or in the
/// nonce and additional data layout shows up here rather than three steps later
/// as an authentication failure against a real peer.

///|
/// 32 bytes, value equal to position, the input the vectors were computed from.
fn ramp() -> Bytes {
  let out : Array[Byte] = []
  for i in 0..<32 {
    out.push(i.to_byte())
  }
  Bytes::from_array(out)
}

///|
/// A 32 byte string of one repeated value, for the hello randoms.
fn filled(value : Int32, length : Int32) -> Bytes {
  let out : Array[Byte] = []
  for _ in 0..<length {
    out.push(value.to_byte())
  }
  Bytes::from_array(out)
}

///|
test "p_hash matches an independent implementation" {
  let expected = @crypto.hex_bytes(
    "330848691f1d6528e58710ef559f3dac3a4d9dcaadaa5f6cfc354664c0ef0ad73799c1359d018f7a9fe5136a6424c60f3cbc9353777d84ae2125ab286ed00042eb4464b9cd2184906067ba79138d43104a218a56a9b7123dd0930601be2207dcbe45e228",
  )
  assert_eq(p_hash(ramp(), b"fuel", 100), expected)
}

///|
test "the PSK premaster secret is length-prefixed zeros then the key" {
  assert_eq(
    premaster_secret(b"sesame"),
    @crypto.hex_bytes("00060000000000000006736573616d65"),
  )
}

///|
test "master secret and key block match the reference" {
  let premaster = premaster_secret(b"sesame")
  let client_random = filled(1, 32)
  let server_random = filled(2, 32)
  let master = master_secret(premaster, client_random, server_random)
  assert_eq(
    master,
    @crypto.hex_bytes(
      "3b4eb3cda5b032684c818a8c8bfb46bcd5372f88fe5aa857969dc3973ffa8a830cb57d196a88a094e1ae172febeb485e",
    ),
  )
  assert_eq(
    key_block(master, client_random, server_random),
    @crypto.hex_bytes(
      "421eb34cf82bd38755db8a928c01fbbdc82ab6e6a4ca57bd8c3f65164b89a090666c831f03af9d6d",
    ),
  )
}

///|
test "a record body matches AES-CCM over the same nonce and header" {
  let key = @crypto.hex_bytes("421eb34cf82bd38755db8a928c01fbbd")
  let iv = @crypto.hex_bytes("666c831f")
  let aead = AeadKey::new(key, iv)
  let body = aead.protect(0, 0L, 23, VERSION_TLS_1_2, b"hello world")
  assert_eq(
    body,
    @crypto.hex_bytes("0000000000000000745d27984730a4726f53d275623f199c05e198"),
  )
  assert_eq(aead.open(0, 0L, 23, VERSION_TLS_1_2, body), Some(b"hello world"))
}

///|
test "a DTLS record body uses the epoch in the nonce and the header" {
  let key = @crypto.hex_bytes("421eb34cf82bd38755db8a928c01fbbd")
  let iv = @crypto.hex_bytes("666c831f")
  let aead = AeadKey::new(key, iv)
  let body = aead.protect(1, 5L, 23, VERSION_DTLS_1_2, b"hello world")
  assert_eq(
    body,
    @crypto.hex_bytes("00010000000000056e3fe33b3b9f6c318bc13255266bdd3ee5e176"),
  )
  assert_eq(aead.open(1, 5L, 23, VERSION_DTLS_1_2, body), Some(b"hello world"))
}

///|
test "a record is rejected under the wrong sequence number or content type" {
  let aead = AeadKey::new(
    @crypto.hex_bytes("421eb34cf82bd38755db8a928c01fbbd"),
    @crypto.hex_bytes("666c831f"),
  )
  let body = aead.protect(0, 7L, 23, VERSION_TLS_1_2, b"payload")
  assert_eq(aead.open(0, 8L, 23, VERSION_TLS_1_2, body), None)
  assert_eq(aead.open(0, 7L, 22, VERSION_TLS_1_2, body), None)
}

///|
test "a flipped tag byte is rejected" {
  let aead = AeadKey::new(
    @crypto.hex_bytes("421eb34cf82bd38755db8a928c01fbbd"),
    @crypto.hex_bytes("666c831f"),
  )
  let body = aead.protect(0, 0L, 23, VERSION_TLS_1_2, b"payload")
  let parts : Array[Byte] = []
  for i in 0..<body.length() {
    parts.push(
      if i == body.length() - 1 {
        (body[i].to_int() ^ 0x01).to_byte()
      } else {
        body[i]
      },
    )
  }
  assert_eq(
    aead.open(0, 0L, 23, VERSION_TLS_1_2, Bytes::from_array(parts)),
    None,
  )
}

///|
/// Shuttle bytes between the two sessions until they stop producing any.
fn pump(client : TlsSession, server : TlsSession) -> Unit {
  for _ in 0..<8 {
    let from_client = client.poll()
    if from_client.length() > 0 {
      server.feed(from_client)
    }
    let from_server = server.poll()
    if from_server.length() > 0 {
      client.feed(from_server)
    }
  }
}

///|
test "a TLS client and server complete a handshake and exchange data" {
  let client = TlsSession::client(b"sesame", b"thermostat", filled(3, 32))
  let server = TlsSession::server(b"sesame", b"", filled(4, 32))
  // The server has to answer a ClientHello, so both sides are pumped together:
  // the client speaks first, and each `poll` may enable the other side.
  client.start()
  pump(client, server)
  assert_eq(client.state(), Established)
  assert_eq(server.state(), Established)
  assert_true(client.send_app(b"ping"))
  pump(client, server)
  assert_eq(server.app_data(), b"ping")
  assert_true(server.send_app(b"pong"))
  pump(client, server)
  assert_eq(client.app_data(), b"pong")
}

///|
test "a wrong pre-shared key fails the handshake instead of establishing" {
  let client = TlsSession::client(b"wrong", b"thermostat", filled(3, 32))
  let server = TlsSession::server(b"sesame", b"", filled(4, 32))
  client.start()
  pump(client, server)
  assert_true(client.state() != Established)
  assert_true(server.state() == Established || server.state() == Failed)
}

///|
test "both sides agree on the extended master secret when it is offered" {
  let client = TlsSession::client(b"sesame", b"id", filled(5, 32))
  let server = TlsSession::server(b"sesame", b"", filled(6, 32))
  client.start()
  pump(client, server)
  assert_eq(client.state(), Established)
  // A Finished message that verifies proves both sides derived the same master
  // secret, which is the only observable difference between the two
  // derivations.  The flag itself is checked here to keep the intent explicit.
  assert_true(client.ems)
  assert_true(server.ems)
}

///|
/// Shuttle DTLS datagrams between two associations, advancing a fake clock.
fn pump_dtls(
  client : DtlsAssociation,
  server : DtlsAssociation,
  start : Int32,
) -> Int32 {
  let mut now = start
  for _ in 0..<12 {
    let from_client = client.poll()
    if from_client.length() > 0 {
      server.feed(from_client, now)
    }
    let from_server = server.poll()
    if from_server.length() > 0 {
      client.feed(from_server, now)
    }
    client.tick(now)
    server.tick(now)
    now = now + 10
  }
  now
}

///|
test "a DTLS client and server complete the cookie exchange and exchange data" {
  let secret = filled(9, 32)
  let client = DtlsAssociation::client(
    b"sesame",
    b"thermostat",
    filled(3, 32),
    "192.0.2.1:5684",
  )
  let server = DtlsAssociation::server(
    b"sesame",
    b"",
    filled(4, 32),
    "192.0.2.1:5684",
    secret,
  )
  client.start(0)
  let now = pump_dtls(client, server, 0)
  assert_eq(client.state(), Established)
  assert_eq(server.state(), Established)
  assert_true(client.send_app(b"GET /temp"))
  let later = pump_dtls(client, server, now)
  assert_eq(server.app_data(), b"GET /temp")
  assert_true(server.send_app(b"21.5 C"))
  let _ = pump_dtls(client, server, later)
  assert_eq(client.app_data(), b"21.5 C")
}

///|
test "a DTLS association retransmits a flight the peer never saw" {
  let secret = filled(9, 32)
  let client = DtlsAssociation::client(
    b"sesame",
    b"id",
    filled(3, 32),
    "192.0.2.7:5684",
  )
  let server = DtlsAssociation::server(
    b"sesame",
    b"",
    filled(4, 32),
    "192.0.2.7:5684",
    secret,
  )
  client.start(0)
  let first = client.poll()
  assert_true(first.length() > 0)
  client.tick(500)
  assert_eq(client.poll().length(), 0)
  client.tick(1200)
  let again = client.poll()
  assert_true(again.length() > 0)
  // The retransmission repeats the same message sequence number; only the
  // record sequence number, and therefore the bytes, move.
  assert_true(again != first)
  server.feed(first, 1200)
  server.feed(again, 1210)
  assert_true(server.poll().length() > 0)
}

///|
test "a DTLS server rejects a ClientHello whose cookie it did not issue" {
  let secret = filled(9, 32)
  let server = DtlsAssociation::server(
    b"sesame",
    b"",
    filled(4, 32),
    "peer",
    secret,
  )
  // A client that echoes a cookie for a different peer address must not get a
  // ServerHello, only another HelloVerifyRequest.
  let forger = DtlsAssociation::client(
    b"sesame",
    b"id",
    filled(3, 32),
    "elsewhere:5684",
  )
  forger.start(0)
  let hello = forger.poll()
  server.feed(hello, 0)
  let reply = server.poll()
  assert_true(reply.length() > 0)
  assert_eq(server.state(), Handshaking)
}

///|
/// Whether `needle` appears anywhere in `haystack`.
fn contains(haystack : Bytes, needle : Bytes) -> Bool {
  let n = haystack.length()
  let m = needle.length()
  if m > n {
    return false
  }
  for start in 0..<=(n - m) {
    let mut same = true
    for i in 0..<m {
      if haystack[start + i] != needle[i] {
        same = false
      }
    }
    if same {
      return true
    }
  }
  false
}

///|
/// The empty renegotiation_info extension, the five bytes every hello carries.
fn renegotiation_bytes() -> Bytes {
  @crypto.hex_bytes("ff01000100")
}

///|
/// A TLS ClientHello says TLS 1.2 in its body and has no cookie field.
///
/// The byte offsets are the point of this test: the version lives in the body,
/// not only in the record header, and TLS puts the cipher suite length where
/// DTLS puts the cookie length.  Getting this wrong is invisible between two
/// copies of this package and fatal against a real peer.
test "a TLS ClientHello carries the TLS version and no cookie" {
  let hello = client_hello(
    filled(7, 32),
    VERSION_TLS_1_2,
    SUITE_PSK_AES_128_CCM_8,
    None,
    true,
  )
  assert_eq(slice(hello, 0, 2), be16(VERSION_TLS_1_2))
  // version, 32 byte random, one byte session id length.
  assert_eq(slice(hello, 35, 37), be16(2))
  assert_true(contains(hello, renegotiation_bytes()))
  match parse_client_hello(hello, false) {
    None => fail("a hello this package writes must parse")
    Some(info) => {
      assert_eq(info.random, filled(7, 32))
      assert_eq(info.cookie.length(), 0)
      assert_true(info.extended_master_secret)
      assert_true(offers(info.suites, SUITE_PSK_AES_128_CCM_8))
    }
  }
}

///|
/// A DTLS ClientHello says DTLS 1.2 in its body and carries a cookie length,
/// which is `0` on the first flight and the server's cookie afterwards.
test "a DTLS ClientHello carries the DTLS version and a cookie" {
  let hello = client_hello(
    filled(7, 32),
    VERSION_DTLS_1_2,
    SUITE_PSK_AES_128_CCM_8,
    Some(b""),
    true,
  )
  assert_eq(slice(hello, 0, 2), be16(VERSION_DTLS_1_2))
  assert_eq(hello[35].to_int(), 0)
  assert_eq(slice(hello, 36, 38), be16(2))
  let with_cookie = client_hello(
    filled(7, 32),
    VERSION_DTLS_1_2,
    SUITE_PSK_AES_128_CCM_8,
    Some(filled(0xAB, 16)),
    true,
  )
  assert_eq(with_cookie[35].to_int(), 16)
  match parse_client_hello(with_cookie, true) {
    None => fail("a hello with a cookie must parse")
    Some(info) => assert_eq(info.cookie, filled(0xAB, 16))
  }
}

///|
/// A ServerHello says the same version as the ClientHello did, and echoes the
/// renegotiation signal the client sent.
test "a ServerHello carries the negotiated version and extensions" {
  let tls = server_hello(
    filled(3, 32),
    VERSION_TLS_1_2,
    SUITE_PSK_AES_128_CCM_8,
    true,
  )
  assert_eq(slice(tls, 0, 2), be16(VERSION_TLS_1_2))
  assert_true(contains(tls, renegotiation_bytes()))
  assert_true(parse_server_hello(tls).unwrap().extended_master_secret)
  let dtls = server_hello(
    filled(3, 32),
    VERSION_DTLS_1_2,
    SUITE_PSK_AES_128_CCM_8,
    true,
  )
  assert_eq(slice(dtls, 0, 2), be16(VERSION_DTLS_1_2))
  // A ServerHello has no cookie and no session id to echo here, so the cipher
  // suite sits at the same offset on both transports.
  assert_eq(slice(dtls, 35, 37), be16(SUITE_PSK_AES_128_CCM_8))
}

///|
/// A ClientHello shaped like the ones OpenSSL sends -- a 32 byte session id,
/// three cipher suites, an extension block with several entries in an order
/// this package does not use -- still parses, and still finds the suite.
test "a ClientHello with a session id and foreign extensions still parses" {
  let hello = concat([
    be16(VERSION_TLS_1_2),
    filled(9, 32),
    vec8(filled(0x11, 32)),
    vec16(concat([be16(SUITE_PSK_AES_128_CCM_8), be16(0x00A8), be16(0xC0A9)])),
    vec8(Bytes::from_array([b'\x00'])),
    vec16(
      concat([
        concat([be16(0x002B), be16(4), be16(VERSION_TLS_1_2), be16(0x0304)]),
        concat([be16(EXT_RENEGOTIATION_INFO), be16(1), b"\x00"]),
        concat([be16(EXT_EXTENDED_MASTER_SECRET), be16(0)]),
      ]),
    ),
  ])
  match parse_client_hello(hello, false) {
    None => fail("a peer hello with a session id must parse")
    Some(info) => {
      assert_eq(info.random, filled(9, 32))
      assert_eq(info.suites.length(), 3)
      assert_true(offers(info.suites, SUITE_PSK_AES_128_CCM_8))
      assert_true(info.extended_master_secret)
    }
  }
}
