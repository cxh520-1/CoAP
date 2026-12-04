///|
/// A recorded CoAP session between one client and one server, printed as a
/// packet trace.  It runs entirely in process: the "network" is a function that
/// moves bytes between the two Sans-IO endpoints, which is exactly why the
/// protocol logic can be exercised without opening a socket.
///
/// Run with `moon run cmd/demo`.

///|
fn banner(title : String) -> Unit {
  println("")
  println("=== \{title} ===")
}

///|
fn show(direction : String, bytes : Bytes, msg : @wire.Message) -> Unit {
  println(
    "\{direction} \{pad_right(msg.to_line(), 61)} | \{@wire.hex_encode(bytes)}",
  )
}

///|
fn show_head(direction : String, bytes : Bytes, msg : @wire.Message) -> Unit {
  println(
    "\{direction} \{pad_right(msg.to_line(), 61)} | \{@wire.hex_encode(@wire.slice_bytes(bytes, 0, 16))}... (\{bytes.length().to_int()} B)",
  )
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
fn payload_of(n : Int32) -> Bytes {
  let out : Array[Byte] = []
  for i in 0..<n {
    out.push(@wire.int_byte((i * 7 + 3) % 251))
  }
  Bytes::from_array(out)
}

///|
fn checksum(data : Bytes) -> Int32 {
  let mut acc = 0
  for i in 0..<data.length().to_int() {
    acc = (acc * 31 + @wire.byte_int(data[i])) % 1000003
  }
  acc
}

///|
fn health_text(health : @stream.Health) -> String {
  match health {
    @stream.Alive => "alive"
    @stream.Checking => "checking"
    @stream.Unresponsive => "unresponsive"
    @stream.Closing => "closing"
    @stream.Closed => "closed"
  }
}

///|
/// Build the demo server: an observable temperature sensor, a writable config
/// resource and a 6 KiB blob that only fits the wire through block-wise
/// transfer.
fn build_server(
  temperature : Array[Int32],
  config_size : Array[Int32],
) -> @server.Server {
  let server = @server.Server::new()
  server.add(
    @server.Resource::new("/sensors/temp", fn(_request) {
      @server.Response::text("\{temperature[0]}.5 C")
    })
    .with_title("Room temperature")
    .with_type("temperature-c")
    .with_content_format(@wire.CT_TEXT_PLAIN)
    .with_observable(true),
  )
  server.add(
    @server.Resource::new("/config", fn(request) {
      config_size[0] = request.payload().length().to_int()
      @server.Response::new(@wire.Code::changed()).with_payload(
        @utf8.encode("stored \{config_size[0]} bytes"),
      )
    })
    .with_title("Device configuration")
    .with_type("application/octet-stream")
    .with_content_format(@wire.CT_OCTET_STREAM)
    .with_methods(@server.METHOD_GET | @server.METHOD_PUT),
  )
  server.add(
    @server.Resource::new("/firmware", fn(_request) {
      @server.Response::content(@wire.CT_OCTET_STREAM, payload_of(6144))
    })
    .with_title("Firmware image")
    .with_content_format(@wire.CT_OCTET_STREAM)
    .with_type("application/octet-stream"),
  )
  server
}

///|
fn main {
  let temperature : Array[Int32] = [21]
  let config_size : Array[Int32] = [0]
  let server = build_server(temperature, config_size)
  let client = @client.Client::new()
  let remote = "192.0.2.10:5683"
  let mut now = 0
  let mut next_mid = 0x7000

  banner("1. CoRE Link Format discovery")
  let discovery = client.request(
    @wire.Con,
    @wire.Code::get(),
    "/.well-known/core",
    now,
  )
  let discovery_wire = discovery.encode().unwrap()
  show("C->S", discovery_wire, discovery)
  let discovery_reply = server
    .handle_wire(remote, discovery_wire)
    .unwrap()
    .unwrap()
  let discovery_msg = @wire.Message::decode(discovery_reply).unwrap()
  show("S->C", discovery_reply, discovery_msg)
  println("     resources: \{@utf8.decode_lossy(discovery_msg.payload()[:])}")
  let _ = client.on_message(discovery_msg, now)

  banner("2. GET with a block-wise download of a 6 KiB representation")
  let mut block_num = 0
  let reassembled : Array[Byte] = []
  let mut more = true
  while more {
    let base = client.request(@wire.Con, @wire.Code::get(), "/firmware", now)
    let request = @client.Client::with_block2(base, block_num, 6)
    let wire = request.encode().unwrap()
    let reply_wire = server.handle_wire(remote, wire).unwrap().unwrap()
    let reply = @wire.Message::decode(reply_wire).unwrap()
    let block = @blockwise.Block::from_message(reply, @wire.OPT_BLOCK2)
      .unwrap()
      .unwrap()
    println(
      "  block \{block_num}: \{pad_right("\{reply.payload().length().to_int()} bytes, more=\{block.more()}", 34)} | \{@wire.hex_encode(@wire.slice_bytes(reply_wire, 0, 16))}...",
    )
    for i in 0..<reply.payload().length().to_int() {
      reassembled.push(reply.payload()[i])
    }
    more = block.more()
    block_num = block_num + 1
    now = now + 10
    let _ = client.on_message(reply, now)
  }
  let body = Bytes::from_array(reassembled)
  println(
    "  reassembled \{body.length().to_int()} bytes, checksum \{checksum(body)}, expected \{checksum(payload_of(6144))}",
  )

  banner("3. Block1 upload of a 1500 byte configuration")
  let config_body = payload_of(1500)
  let mut offset = 0
  let mut upload_num = 0
  let mut done = false
  while !done {
    let end = if offset + 512 > 1500 { 1500 } else { offset + 512 }
    let is_last = end == 1500
    let request = @wire.Message::new(
        @wire.Con,
        @wire.Code::put(),
        0x6100 + upload_num,
        b"\x77\x01",
      )
      .set_uri_path("/config")
      .add_option(
        @blockwise.Block::new(upload_num, !is_last, 5).to_option(
          @wire.OPT_BLOCK1,
        ),
      )
      .with_payload(@wire.slice_bytes(config_body, offset, end))
    let wire = request.encode().unwrap()
    let reply_wire = server.handle_wire(remote, wire).unwrap().unwrap()
    let reply = @wire.Message::decode(reply_wire).unwrap()
    println(
      "  block \{upload_num} (\{end - offset} bytes) -> \{pad_right(reply.code().reason(), 16)} | \{@wire.hex_encode(reply_wire)}",
    )
    done = is_last
    offset = end
    upload_num = upload_num + 1
  }
  println(
    "  server stored \{config_size[0]} bytes, checksum \{checksum(config_body)}",
  )

  banner("4. Observe: register, then two notifications")
  let observe_request = client.observe("/sensors/temp", now)
  let observe_wire = observe_request.encode().unwrap()
  let observe_reply = server.handle_wire(remote, observe_wire).unwrap().unwrap()
  let observe_msg = @wire.Message::decode(observe_reply).unwrap()
  show("C->S", observe_wire, observe_request)
  show("S->C", observe_reply, observe_msg)
  let _ = client.on_message(observe_msg, now)
  println(
    "  observers for /sensors/temp: \{server.observer_count("/sensors/temp")}",
  )
  for round in 1..<=2 {
    temperature[0] = temperature[0] + 1
    let notes = server.notifications(
      "/sensors/temp",
      @wire.Code::content(),
      @utf8.encode("\{temperature[0]}.5 C"),
      now + round * 30,
      fn() {
        next_mid = next_mid + 1
        next_mid
      },
    )
    for note in notes {
      let wire = note.encode().unwrap()
      show("S->C", wire, note)
    }
  }

  banner("5. Loss and retransmission")
  let lost = client.request(@wire.Con, @wire.Code::get(), "/sensors/temp", now)
  let lost_wire = lost.encode().unwrap()
  show("C->S", lost_wire, lost)
  println("  ... first response is dropped by the network ...")
  let early = client.tick(now + 100)
  println(
    "  tick at +100 ms  -> \{early.length().to_int()} retransmissions (still waiting)",
  )
  let timeout = client.tick(now + 5000)
  for action in timeout {
    match action {
      @client.Retransmit(msg) =>
        println(
          "  tick at +5000 ms -> retransmit mid=\{msg.message_id()} token=\{@wire.hex_encode(msg.token())}",
        )
      @client.Send(_) => println("  queued request released")
      @client.TimedOut(_) => println("  timed out")
    }
  }
  // The retransmission is answered this time.
  let late_reply = server.handle_wire(remote, lost_wire).unwrap().unwrap()
  let late_msg = @wire.Message::decode(late_reply).unwrap()
  show("S->C", late_reply, late_msg)
  match client.on_message(late_msg, now + 5000) {
    @client.Reply(reply) =>
      println(
        "  client matched the reply: \{reply.code().reason()} \{@utf8.decode_lossy(reply.payload()[:])}",
      )
    _ => println("  client did not match the reply")
  }

  banner("6. The same exchange over CoAP over TCP (RFC 8323)")
  let tcp_msg = @wire.Message::new(@wire.Non, @wire.Code::get(), 0, b"\x0a\x0b").set_uri_path(
    "/sensors/temp",
  )
  let frame = @stream.frame(tcp_msg)
  println("  frame: \{@wire.hex_encode(frame)}")
  println(
    "  length field covers options and payload, no version, no message id",
  )
  let decoder = @stream.Decoder::new()
  let half = frame.length().to_int() / 2
  let _ = decoder.push(@wire.slice_bytes(frame, 0, half))
  println(
    "  after first \{half} bytes the decoder holds \{decoder.buffered()} bytes",
  )
  let decoded = decoder
    .push(@wire.slice_bytes(frame, half, frame.length().to_int()))
    .unwrap()
  if decoded.length().to_int() == 1 {
    println("  decoded: \{decoded[0].to_line()}")
  }
  let connection = @stream.Connection::new()
  match connection.on_message(@stream.csm(1152, true), 0) {
    @stream.PeerCsm(size, block_wise) =>
      println("  peer CSM: max-message-size=\{size} block-wise=\{block_wise}")
    _ => println("  unexpected signalling message")
  }
  banner("7. TCP connection lifecycle: CSM first, then keepalive (RFC 8323)")
  let stream_conn = @stream.Connection::new()
  match stream_conn.on_message(@stream.csm(1152, true), 0) {
    @stream.PeerCsm(size, block_wise) =>
      println("  peer CSM: max-message-size=\{size} block-wise=\{block_wise}")
    _ => println("  unexpected signalling message")
  }
  println("  ready to carry requests: \{stream_conn.is_ready()}")
  // 30 s of silence: the endpoint probes instead of trusting the socket.
  let probe = stream_conn.ping_due(30000).unwrap()
  println(
    "  idle 30 s -> ping token=\{@wire.hex_encode(probe.token())} wire=\{@wire.hex_encode(@stream.frame(probe))}",
  )
  println(
    "  health while the probe is out: \{health_text(stream_conn.health(31000))}",
  )
  let _ = stream_conn.on_message(@stream.pong(probe.token(), false), 31500)
  println(
    "  pong at +31.5 s -> health=\{health_text(stream_conn.health(31500))}",
  )
  let silent = stream_conn.ping_due(62000).unwrap()
  println(
    "  peer silent again -> ping token=\{@wire.hex_encode(silent.token())}",
  )
  println(
    "  no pong for 10 s -> health=\{health_text(stream_conn.health(72000))}, the caller aborts and closes",
  )

  banner("8. A message before the CSM is a protocol violation (RFC 8323 3.3)")
  let raw = @stream.Connection::new()
  match raw.on_message(tcp_msg, 0) {
    @stream.ProtocolViolation(text) => println("  rejected: \{text}")
    _ => println("  accepted, which would be a bug")
  }
  println(
    "  reply to send: \{@stream.abort_message("CSM must be the first message").to_line()}",
  )

  banner("9. OSCORE: the same request, encrypted end to end (RFC 8613)")
  let secret = @wire.hex_decode("0102030405060708090a0b0c0d0e0f10").unwrap()
  let salt = @wire.hex_decode("9e7ca92223786340").unwrap()
  let client_ctx = @oscore.SecurityContext::new(secret, salt, b"", b"\x01", b"")
  let server_ctx = @oscore.SecurityContext::new(secret, salt, b"\x01", b"", b"")
  let secured = @oscore.protect_request(
    client_ctx,
    @wire.Message::new(
      @wire.Con,
      @wire.Code::get(),
      0x5D1F,
      b"\x00\x00\x39\x74",
    ).set_uri_path("/sensors/temp"),
  )
  let outer = secured.message()
  println("  outer line : \{outer.to_line()}")
  println("  outer wire : \{@wire.hex_encode(outer.encode().unwrap())}")
  println(
    "  the GET method and the path are inside the ciphertext; the token and the class U options stay visible",
  )
  match @oscore.unprotect_request(server_ctx, outer) {
    Ok(opened) => println("  server read: \{opened.message().to_line()}")
    Err(_) => println("  server rejected the message")
  }
  banner(
    "10. A cached representation revalidates instead of re-sending (RFC 7252 5.6)",
  )
  let cache = @cache.Cache::new()
  let fetch = client.request(@wire.Con, @wire.Code::get(), "/sensors/temp", now)
  let fetch_wire = fetch.encode().unwrap()
  let cache_reply_wire = server
    .handle_wire(remote, fetch_wire)
    .unwrap()
    .unwrap()
  let cache_reply = @wire.Message::decode(cache_reply_wire).unwrap()
  show("C->S", fetch_wire, fetch)
  show("S->C", cache_reply_wire, cache_reply)
  let stored = cache.store(remote, "/sensors/temp", cache_reply, now)
  let tag_hex = match cache.lookup(remote, "/sensors/temp", now) {
    @cache.Fresh(entry) => @wire.hex_encode(entry.etag())
    @cache.Stale(entry) => @wire.hex_encode(entry.etag())
    @cache.Miss => "-"
  }
  println("  stored=\{stored} entries=\{cache.len()} etag=\{tag_hex}")
  // Sixty seconds later the entry is stale, so its ETag goes back instead of a
  // plain GET: that is what turns a refetch into a 2.03.
  let later = now + 61000
  let mut stale_age = -1
  let mut conditional : @wire.Message? = None
  match cache.lookup(remote, "/sensors/temp", later) {
    @cache.Stale(entry) => {
      stale_age = entry.age(later)
      conditional = Some(
        @cache.with_validator(
          client.request(@wire.Con, @wire.Code::get(), "/sensors/temp", later),
          entry,
        ),
      )
    }
    @cache.Fresh(entry) => stale_age = entry.age(later)
    @cache.Miss => ()
  }
  println("  at +61 s the entry is stale: age=\{stale_age} s, max-age=60 s")
  let conditional_msg = conditional.unwrap()
  let conditional_wire = conditional_msg.encode().unwrap()
  let valid_wire = server
    .handle_wire(remote, conditional_wire)
    .unwrap()
    .unwrap()
  let valid_msg = @wire.Message::decode(valid_wire).unwrap()
  show("C->S", conditional_wire, conditional_msg)
  show("S->C", valid_wire, valid_msg)
  println(
    "  payload returned: \{valid_msg.payload().length().to_int()} bytes; revalidated=\{cache.revalidate(remote, "/sensors/temp", valid_msg, later)}",
  )

  banner(
    "11. Observe a 6 KiB representation: one block per notification (RFC 7959 3.4)",
  )
  let big_server = @server.Server::new()
  big_server.add(
    @server.Resource::new("/firmware", fn(_request) {
      @server.Response::content(@wire.CT_OCTET_STREAM, payload_of(6144))
    })
    .with_title("Firmware image")
    .with_content_format(@wire.CT_OCTET_STREAM)
    .with_type("application/octet-stream")
    .with_observable(true),
  )
  let big_client = @client.Client::new()
  let watch = big_client.observe("/firmware", now)
  let watch_wire = watch.encode().unwrap()
  let watch_reply_wire = big_server
    .handle_wire(remote, watch_wire)
    .unwrap()
    .unwrap()
  let watch_reply = @wire.Message::decode(watch_reply_wire).unwrap()
  show("C->S", watch_wire, watch)
  show_head("S->C", watch_reply_wire, watch_reply)
  let observe_value = match watch_reply.uint_option(@wire.OPT_OBSERVE) {
    Some(value) => "\{value}"
    None => "-"
  }
  println(
    "  the registration already answers with one block: \{watch_reply.payload().length().to_int()} bytes, observe=\{observe_value}",
  )
  let mut note_mid = 0x7800
  let notes = big_server.notifications(
    "/firmware",
    @wire.Code::content(),
    payload_of(6144),
    now + 30,
    fn() {
      note_mid = note_mid + 1
      note_mid
    },
  )
  assert_true(notes.length().to_int() == 1)
  let note = notes[0]
  let note_wire = note.encode().unwrap()
  show_head("S->C", note_wire, note)
  let note_block = @blockwise.Block::from_message(note, @wire.OPT_BLOCK2)
    .unwrap()
    .unwrap()
  let flag = if note_block.more() { "1" } else { "0" }
  let size2_text = match note.uint_option(@wire.OPT_SIZE2) {
    Some(value) => "\{value}"
    None => "-"
  }
  println(
    "  notification = block \{note_block.num()}/\{flag}/\{note_block.size()}, size2=\{size2_text}",
  )
  // Fetch the remaining blocks with ordinary GETs on their own tokens, letting
  // the collector check that every block carries the same ETag.
  let collector = @blockwise.Block2Collector::new()
  let _ = collector.push(note)
  let total_blocks = @blockwise.block_count(6144, note_block.szx())
  let mut next_num = collector.expected_num()
  let mut watched : Bytes? = None
  while next_num < total_blocks {
    let request = big_client.block_request(
      "/firmware",
      next_num,
      note_block.szx(),
      now + 31 + next_num,
    )
    let wire = request.encode().unwrap()
    let reply_wire = big_server.handle_wire(remote, wire).unwrap().unwrap()
    let reply = @wire.Message::decode(reply_wire).unwrap()
    let more = match @blockwise.Block::from_message(reply, @wire.OPT_BLOCK2) {
      Ok(Some(block)) => block.more()
      _ => false
    }
    println(
      "  block \{next_num} via token \{@wire.hex_encode(request.token())}: \{reply.payload().length().to_int()} bytes, more=\{more}",
    )
    match collector.push(reply) {
      Ok(@blockwise.Complete(body)) => watched = Some(body)
      Err(err) => abort("blocks must reassemble: \{err}")
      _ => ()
    }
    next_num = next_num + 1
  }
  let body = watched.unwrap()
  println(
    "  reassembled \{body.length().to_int()} bytes under one ETag, checksum \{checksum(body)}",
  )

  println("")

  println(
    "done: \{client.pending()} exchange(s) still open - the observe subscription by design, everything else was retired by its response",
  )
}
