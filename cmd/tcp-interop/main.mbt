///|
/// The other half of the interoperability test: a MoonBit endpoint that talks
/// to aiocoap over a real TCP connection.
///
/// The unit tests in `packages/tcp` prove this implementation is consistent with
/// itself.  They cannot prove it is consistent with anyone else — a shared
/// misunderstanding of RFC 8323 would pass both sides.  This program is what
/// breaks that symmetry: one run is driven by aiocoap as the client, the other
/// by aiocoap as the server, and the transcript of both goes into the CI log.
///
/// ```text
/// tcp-interop server 127.0.0.1:56840    # wait for aiocoap's client
/// tcp-interop client 127.0.0.1:56841    # talk to aiocoap's server
/// ```

///|
/// A resource whose body identifies which implementation produced it.
///
/// POST is accepted as well as GET: a peer that sends one should get `2.04`
/// with its own payload back, and a resource that silently only allows GET
/// would answer `4.05` instead — a correct refusal, but not what the
/// interoperability test is trying to show.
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
/// Serve exactly two requests (the GET and the POST aiocoap's client sends),
/// then report what happened.
///
/// Bounded on purpose: the process has to exit on its own for CI to move on,
/// and a server that waits forever would turn a failed handshake into a hung
/// job instead of a failed one.
async fn run_server(addr : String, idle_ms : Int32) -> Unit {
  let server = @server.Server::new()
  server.add(hello_resource())
  let listener = @tcp.ServerEndpoint::bind(server, addr)
  println("moonbit: listening on \{listener.local_addr()}")
  // Two connections rather than one: a peer that probes the port and hangs
  // up before sending anything must not consume the slot the real client
  // needs.  A connection with no requests is simply served and closed.
  listener.run(max_connections=2, max_requests_per_connection=2, idle_ms~)
  let requests = listener.requests()
  let replies = listener.replies()
  println("moonbit: served \{requests} requests with \{replies} responses")
  // A GET and a POST are what the client sends; anything less means a handshake
  // or a frame was lost, and the CI step should fail rather than pass quietly.
  if requests < 2 {
    abort("expected the peer's GET and POST, got \{requests} requests")
  }
}

///|
/// Talk to a peer's server: one GET, then one POST echoing a body.
async fn run_client(addr : String) -> Unit {
  let client = match @tcp.ClientEndpoint::connect(addr, timeout_ms=5000) {
    Ok(client) => client
    Err(err) => abort("connect failed: \{err.to_string()}")
  }
  let get = match client.get("/hello", timeout_ms=5000) {
    Ok(reply) => reply
    Err(err) => abort("GET failed: \{err.to_string()}")
  }
  let body = @utf8.decode(get.payload())
  println("moonbit: GET -> \{get.code().to_dotted()} \"\{body}\"")
  if get.code().to_dotted() != "2.05" {
    abort("expected 2.05, got \{get.code().to_dotted()}")
  }
  let post = match
    client.post("/hello", @utf8.encode("ping from moonbit"), timeout_ms=5000) {
    Ok(reply) => reply
    Err(err) => abort("POST failed: \{err.to_string()}")
  }
  let echoed = @utf8.decode(post.payload())
  println("moonbit: POST -> \{post.code().to_dotted()} \"\{echoed}\"")
  if !post.code().is_success() {
    abort("expected a 2.xx, got \{post.code().to_dotted()}")
  }
  client.close()
}

///|
/// Entry point.  Arguments are read from the environment arguments rather than
/// a flag parser: this program has exactly two modes and one address.
async fn main {
  let args = @env.args()
  if args.length() < 3 {
    println("usage: tcp-interop server|client host:port")
    return
  }
  let mode = args[1]
  let addr = args[2]
  if mode == "server" {
    run_server(addr, 3000)
  } else if mode == "client" {
    run_client(addr)
  } else {
    println("unknown mode \{mode}; expected server or client")
  }
}
