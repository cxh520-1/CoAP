///|
/// A CoAP server and client over plain UDP and over DTLS, used to interoperate
/// with another implementation from the command line.
///
/// The peer in CI is libcoap: `coap-client` against our server, and our client
/// against `coap-server`, once per transport.  The protocol work is the same
/// `Server::handle_wire` and `Client` the library always uses, and the DTLS
/// record layer sits underneath it unchanged, so this program only supplies the
/// socket and the key.

///|
/// The key both sides use when the caller does not name one.  ASCII, because
/// libcoap takes a pre-shared key as a string and would read a hex string as
/// sixteen literal characters.
const DEFAULT_PSK : String = "moonbit-interop-psk"

///|
/// The identity sent in the ClientKeyExchange.  libcoap's `coap-server` accepts
/// any identity for a single-key configuration, and `coap-client -u` sends this
/// one.
const DEFAULT_IDENTITY : String = "moonbit"

///|
/// A resource that answers GET and echoes a POST body back with `2.04`.
fn hello_resource() -> @server.Resource {
  @server.Resource::new("/hello", fn(request) {
    if request.code().bits() == @wire.Code::post().bits() {
      @server.Response::new(@wire.Code::changed()).with_payload(
        request.payload(),
      )
    } else {
      @server.Response::text("hello from moonbit")
    }
  }).with_methods(@server.METHOD_GET | @server.METHOD_POST)
}

///|
/// The server both transports serve from.
fn hello_server() -> @server.Server {
  let server = @server.Server::new()
  server.add(hello_resource())
  server
}

///|
/// Serve plain UDP until the listener has been idle for `idle_ms`.
async fn run_server(addr : String) -> Unit {
  let listener = @udp.ServerEndpoint::bind(hello_server(), addr)
  println("udp-interop: listening on \{listener.local_addr()}")
  listener.run(max_datagrams=8, idle_ms=2500)
  println(
    "udp-interop: served \{listener.datagrams()} datagrams, answered \{listener.replies()}",
  )
  listener.close()
}

///|
/// One GET over plain UDP.
async fn run_client(addr : String, path : String) -> Unit {
  let client = @udp.ClientEndpoint::connect(addr)
  match client.get(path, timeout_ms=4000) {
    Ok(reply) => {
      println("udp-interop: GET -> \{reply.code().to_dotted()}")
      println("udp-interop: body '\{@utf8.decode(reply.payload())}'")
    }
    Err(err) => println("udp-interop: GET failed, \{err.to_string()}")
  }
  client.close()
}

///|
/// Serve CoAP over DTLS until the listener has been idle for `idle_ms`.
async fn run_dtls_server(addr : String, psk : Bytes) -> Unit {
  let listener = @udp.SecureServerEndpoint::bind(
    hello_server(),
    addr,
    psk~,
    hint=b"",
    seed=@crypto.sha256(b"udp-interop server"),
  )
  println("udp-interop: listening on \{listener.local_addr()} (DTLS)")
  listener.run(max_datagrams=0, idle_ms=2500)
  println(
    "udp-interop: \{listener.handshakes()} handshake(s), \{listener.datagrams()} datagrams, answered \{listener.replies()}",
  )
  listener.close()
}

///|
/// One GET over DTLS.  A libcoap server answers `/time`; our own answers
/// `/hello`, which is why the path is an argument.
async fn run_dtls_client(addr : String, path : String, psk : Bytes) -> Unit {
  let client = @udp.SecureClientEndpoint::connect(
    addr,
    psk~,
    identity=@utf8.encode(DEFAULT_IDENTITY),
    seed=@crypto.sha256(b"udp-interop client"),
  )
  match client.get(path, timeout_ms=8000) {
    Some(reply) => {
      println("udp-interop: GET -> \{reply.code().to_dotted()}")
      println("udp-interop: body '\{@utf8.decode(reply.payload())}'")
    }
    None =>
      println(
        "udp-interop: GET failed, established \{client.is_established()}, error '\{client.error()}'",
      )
  }
  client.close()
}

///|
/// Entry point: `udp-interop server|client|dtls-server|dtls-client host:port
/// [path] [psk]`.
async fn main {
  let args = @env.args()
  if args.length() < 3 {
    println(
      "usage: udp-interop server|client|dtls-server|dtls-client host:port [path] [psk]",
    )
    return
  }
  let mode = args[1]
  let addr = args[2]
  let path = if args.length() > 3 { args[3] } else { "/hello" }
  let psk = @utf8.encode(if args.length() > 4 { args[4] } else { DEFAULT_PSK })
  if mode == "server" {
    run_server(addr)
  } else if mode == "client" {
    run_client(addr, path)
  } else if mode == "dtls-server" {
    run_dtls_server(addr, psk)
  } else if mode == "dtls-client" {
    run_dtls_client(addr, path, psk)
  } else {
    println("unknown mode \{mode}")
  }
}
