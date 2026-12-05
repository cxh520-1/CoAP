///|
/// A driver for the TLS and DTLS record layers, used to interoperate with a
/// third-party implementation from the command line.
///
/// Each mode is a byte pipe: it completes the handshake, writes one line of
/// text, and prints what came back.  Keeping the CoAP layer out of this program
/// is deliberate -- what is being tested here is whether another implementation
/// agrees with our records and handshake, not whether it speaks CoAP.  The CoAP
/// over DTLS side is `cmd/udp-interop`; the peer there is libcoap.
///
/// The pre-shared key and the identity arrive as arguments so the same binary
/// can be driven by OpenSSL, by libcoap, or by the other direction of itself.
/// The key is ASCII: libcoap takes a key as a string, and OpenSSL takes one as
/// hex, so the scripts convert, and neither side has to guess what a hex string
/// would have meant as bytes.

///|
/// The key both sides use when the caller does not name one.
const DEFAULT_PSK : String = "moonbit-interop-psk"

///|
/// The identity sent in the ClientKeyExchange when the caller does not name one.
const DEFAULT_IDENTITY : String = "moonbit"

///|
/// What our client sends, and what OpenSSL's `s_server -rev` reverses.
///
/// The trailing newline is part of the message: `-rev` reverses a *line* and
/// waits for the terminator before it answers, so a client that sends no
/// newline gets no reply at all.
const CLIENT_TEXT : String = "hello from moonbit client"

///|
/// What our server answers with.
const SERVER_TEXT : String = "hello from moonbit server"

///|
/// Seconds to milliseconds.
fn ms(seconds : Int32) -> Int32 {
  seconds * 1000
}

///|
/// The client's TLS session.
fn client_session(psk : Bytes, identity : Bytes) -> @tls.TlsSession {
  @tls.TlsSession::client(
    psk,
    identity,
    @crypto.sha256(b"secure-interop client"),
  )
}

///|
/// The server's TLS session.  `hint` is echoed in the ServerKeyExchange; an
/// empty hint means "pick your own identity", which is what OpenSSL and libcoap
/// clients both do by default.
fn server_session(psk : Bytes, hint : Bytes) -> @tls.TlsSession {
  @tls.TlsSession::server(psk, hint, @crypto.sha256(b"secure-interop server"))
}

///|
/// A TLS client: handshake, send one line, print anything that comes back.
async fn tls_client(addr : String, psk : Bytes, identity : Bytes) -> Unit {
  let tcp = @socket.Tcp::connect(@socket.Addr::parse(addr))
  let session = client_session(psk, identity)
  session.start()
  tcp.write(session.poll())
  let mut sent = false
  let mut running = true
  while running {
    match @async.with_timeout_opt(ms(5), () => tcp.read_some(max_len=4096)) {
      None => {
        println(
          "tls-client: timed out, established \{session.is_established()}",
        )
        running = false
      }
      Some(None) => running = false
      Some(Some(bytes)) => {
        session.feed(bytes)
        let out = session.poll()
        if out.length() > 0 {
          tcp.write(out)
        }
        if session.is_established() && !sent {
          let _ = session.send_app(@utf8.encode(CLIENT_TEXT + "\n"))
          tcp.write(session.poll())
          println("tls-client: established, sent '\{CLIENT_TEXT}'")
          sent = true
        }
        let back = session.app_data()
        if back.length() > 0 {
          println("tls-client: received '\{@utf8.decode(back)}'")
          running = false
        }
        if session.state() == @tls.Failed {
          println("tls-client: failed, \{session.error()}")
          running = false
        }
      }
    }
  }
  tcp.close()
}

///|
/// A TLS server: handshake, print what arrives, answer once.
async fn tls_server(addr : String, psk : Bytes, hint : Bytes) -> Unit {
  let listener = @socket.TcpServer(@socket.Addr::parse(addr))
  println("tls-server: listening on \{listener.addr.to_string()}")
  let accepted = @async.with_timeout_opt(ms(20), () => listener.accept())
  match accepted {
    None => println("tls-server: nobody connected")
    Some((tcp, _peer)) => {
      let session = server_session(psk, hint)
      let mut answered = false
      let mut running = true
      while running {
        match
          @async.with_timeout_opt(ms(5), () => tcp.read_some(max_len=4096)) {
          None => running = false
          Some(None) => running = false
          Some(Some(bytes)) => {
            session.feed(bytes)
            let out = session.poll()
            if out.length() > 0 {
              tcp.write(out)
            }
            let plain = session.app_data()
            if plain.length() > 0 {
              println("tls-server: received '\{@utf8.decode(plain)}'")
              if !answered {
                let _ = session.send_app(@utf8.encode(SERVER_TEXT))
                tcp.write(session.poll())
                println("tls-server: replied '\{SERVER_TEXT}'")
                answered = true
              }
              running = false
            }
            if session.state() == @tls.Failed {
              println("tls-server: failed, \{session.error()}")
              running = false
            }
          }
        }
      }
      tcp.close()
    }
  }
  listener.close()
}

///|
/// A DTLS client: handshake over datagrams, send one line, print what arrives.
async fn dtls_client(addr : String, psk : Bytes, identity : Bytes) -> Unit {
  let remote = @socket.Addr::parse(addr)
  let socket = @socket.UdpClient(remote)
  let started = @async.now()
  let now = fn() { (@async.now() - started).to_int() }
  let session = @tls.DtlsAssociation::client(
    psk,
    identity,
    @crypto.sha256(b"secure-interop client"),
    remote.to_string(),
  )
  session.start(now())
  socket.send(session.poll())
  let buffer = FixedArray::make(1500, b'\x00')
  let mut sent = false
  let mut sent_at = 0
  let mut running = true
  while running {
    match @async.with_timeout_opt(ms(5), () => socket.recv(buffer)) {
      None => {
        session.tick(now())
        let out = session.poll()
        if out.length() > 0 {
          socket.send(out)
        }
        // A peer with no echo mode -- OpenSSL's DTLS server refuses `-rev` --
        // never answers, so report the handshake instead of waiting out the
        // whole deadline.
        if sent && now() - sent_at > ms(3) {
          println(
            "dtls-client: no answer, established \{session.is_established()}",
          )
          running = false
        } else if !sent && now() > ms(15) {
          println(
            "dtls-client: timed out, established \{session.is_established()}",
          )
          running = false
        }
      }
      Some(length) => {
        let datagram = Bytes::from_iter(buffer.iter().take(length))
        session.feed(datagram, now())
        let out = session.poll()
        if out.length() > 0 {
          socket.send(out)
        }
        if session.is_established() && !sent {
          let _ = session.send_app(@utf8.encode(CLIENT_TEXT + "\n"))
          socket.send(session.poll())
          println("dtls-client: established, sent '\{CLIENT_TEXT}'")
          sent = true
          sent_at = now()
        }
        for part in session.app_messages() {
          println("dtls-client: received '\{@utf8.decode(part)}'")
          running = false
        }
        if session.state() == @tls.Failed {
          println("dtls-client: failed, \{session.error()}")
          running = false
        }
      }
    }
  }
  socket.close()
}

///|
/// A DTLS server: handshake over datagrams, print what arrives, answer once.
///
/// The cookie key and this side's random are derived from constants, which is
/// exactly what a command line test wants -- a fresh, unpredictable value would
/// make the transcript in `docs/` differ from run to run.
async fn dtls_server(addr : String, psk : Bytes, hint : Bytes) -> Unit {
  let listener = @socket.UdpServer(@socket.Addr::parse(addr))
  println("dtls-server: listening on \{listener.addr.to_string()}")
  let started = @async.now()
  let now = fn() { (@async.now() - started).to_int() }
  let buffer = FixedArray::make(1500, b'\x00')
  let mut session : @tls.DtlsAssociation? = None
  let mut peer_addr : @socket.Addr? = None
  let mut answered = false
  while now() < ms(20) {
    match @async.with_timeout_opt(ms(1), () => listener.recvfrom(buffer)) {
      None => {
        match session {
          Some(assoc) => {
            assoc.tick(now())
            let out = assoc.poll()
            if out.length() > 0 {
              match peer_addr {
                Some(peer) => listener.sendto(out, peer)
                None => ()
              }
            }
          }
          None => ()
        }
        if answered {
          break
        }
      }
      Some((length, peer)) => {
        let datagram = Bytes::from_iter(buffer.iter().take(length))
        peer_addr = Some(peer)
        let assoc = match session {
          Some(assoc) => assoc
          None => {
            let created = @tls.DtlsAssociation::server(
              psk,
              hint,
              @crypto.sha256(b"secure-interop server"),
              peer.to_string(),
              @crypto.sha256(b"secure-interop cookie"),
            )
            session = Some(created)
            created
          }
        }
        assoc.feed(datagram, now())
        let out = assoc.poll()
        if out.length() > 0 {
          listener.sendto(out, peer)
        }
        for part in assoc.app_messages() {
          println("dtls-server: received '\{@utf8.decode(part)}'")
          if !answered {
            let _ = assoc.send_app(@utf8.encode(SERVER_TEXT))
            listener.sendto(assoc.poll(), peer)
            println("dtls-server: replied '\{SERVER_TEXT}'")
            answered = true
          }
        }
        if assoc.state() == @tls.Failed {
          println("dtls-server: failed, \{assoc.error()}")
          break
        }
        if answered {
          break
        }
      }
    }
  }
  listener.close()
}

///|
/// Entry point: `secure-interop MODE host:port [psk] [identity]`.
async fn main {
  let args = @env.args()
  if args.length() < 3 {
    println(
      "usage: secure-interop tls-client|tls-server|dtls-client|dtls-server host:port [psk] [identity]",
    )
    return
  }
  let mode = args[1]
  let addr = args[2]
  let psk = @utf8.encode(if args.length() > 3 { args[3] } else { DEFAULT_PSK })
  let identity = @utf8.encode(
    if args.length() > 4 {
      args[4]
    } else {
      DEFAULT_IDENTITY
    },
  )
  if mode == "tls-client" {
    tls_client(addr, psk, identity)
  } else if mode == "tls-server" {
    tls_server(addr, psk, identity)
  } else if mode == "dtls-client" {
    dtls_client(addr, psk, identity)
  } else if mode == "dtls-server" {
    dtls_server(addr, psk, identity)
  } else {
    println("unknown mode \{mode}")
  }
}
