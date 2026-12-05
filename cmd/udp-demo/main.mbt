///|
/// The same protocol, over a socket instead of an in-process pipe.
///
/// `cmd/demo` shows the bytes a CoAP session would put on the wire; this shows
/// the same conversation actually crossing the kernel — a real `UdpServer`
/// bound on the loopback interface, a real `UdpClient` talking to it, and the
/// bytes printed on both sides.  The core is unchanged: the adapter only
/// supplies the clock and the socket.
///
/// Run with `moon run cmd/udp-demo`.

///|
fn banner(title : String) -> Unit {
  println("")
  println("=== \{title} ===")
}

///|
fn pad_right(text : String, width : Int32) -> String {
  let mut out = text
  while out.length() < width {
    out = out + " "
  }
  out
}

///|
fn show(direction : String, bytes : Bytes, line : String) -> Unit {
  println("\{direction} \{pad_right(line, 61)} | \{@wire.hex_encode(bytes)}")
}

///|
/// A body large enough to need Block2: 6144 bytes at 256 bytes per block is 24
/// blocks.  The pattern makes a truncated or reordered reassembly visible
/// without hashing anything.
fn firmware_image() -> Bytes {
  @utf8.encode("0123456789abcdef".repeat(384))
}

///|
async fn main {
  let server = @server.Server::new().with_preferred_szx(4)
  server.add(
    @server.Resource::new("/sensors/temp", fn(_request) {
      @server.Response::text("21.5 C")
    }),
  )
  let image = firmware_image()
  server.add(
    @server.Resource::new("/firmware", fn(_request) {
      @server.Response::content(@wire.CT_TEXT_PLAIN, image)
    }),
  )
  let listener = @udp.ServerEndpoint::bind(server, "127.0.0.1:0")
  let client = @udp.ClientEndpoint::connect(listener.local_addr())
  defer listener.close()
  defer client.close()
  println(
    "server binds \{listener.local_addr()}, client sends to \{client.remote()}",
  )
  @async.with_task_group() <| group => {
    let _serving = group.spawn(() => listener.run(idle_ms=800))
    banner("1. GET /sensors/temp over UDP")
    let request = client
      .client()
      .request(@wire.Con, @wire.Code::get(), "/sensors/temp", client.clock())
    match request.encode() {
      Ok(bytes) => show("-->", bytes, request.to_line())
      Err(err) => abort("request does not encode: \{err}")
    }
    let reply = match client.drive(request, timeout_ms=3000) {
      Ok(reply) => reply
      Err(err) => abort("no response: \{err.to_string()}")
    }
    match reply.encode() {
      Ok(bytes) => show("<--", bytes, reply.to_line())
      Err(err) => abort("response does not encode: \{err}")
    }
    let body = @utf8.decode(reply.payload())
    println("    \{reply.code().to_dotted()} \{body}")
    banner("2. GET /firmware, 6144 bytes in 256-byte blocks")
    let whole = match client.get_whole("/firmware", timeout_ms=5000) {
      Ok(whole) => whole
      Err(err) => abort("no body: \{err.to_string()}")
    }
    let same = whole == image
    println(
      "    reassembled \{whole.length()} bytes, identical to the server copy: \{same}",
    )
    println(
      "    first 16 bytes  \{@wire.hex_encode(@wire.slice_bytes(whole, 0, 16))}",
    )
    println(
      "    last 16 bytes   \{@wire.hex_encode(@wire.slice_bytes(whole, 6128, 6144))}",
    )
  }
  banner("what the socket saw")
  println("    datagrams received  \{listener.datagrams()}")
  println("    datagrams answered  \{listener.replies()}")
}
