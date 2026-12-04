///|
fn content_reply(
  body : String,
  etag : String,
  max_age : Int32,
) -> @wire.Message {
  let mut msg = @wire.Message::new(
    @wire.Ack,
    @wire.Code::content(),
    0x2001,
    b"\x01\x02",
  ).with_payload(@utf8.encode(body))
  if etag != "" {
    msg = msg.add_option(
      @wire.CoapOption::new(@wire.OPT_ETAG, @utf8.encode(etag)),
    )
  }
  if max_age >= 0 {
    msg = msg.add_option(@wire.CoapOption::uint(@wire.OPT_MAX_AGE, max_age))
  }
  msg
}

///|
test "cache: a 2.05 is fresh until Max-Age runs out" {
  let cache = Cache::new()
  assert_true(cache.store("a", "/t", content_reply("21.5 C", "T1", 10), 0))
  match cache.lookup("a", "/t", 5000) {
    Fresh(entry) => {
      assert_eq(@utf8.decode_lossy(entry.payload()[:]), "21.5 C")
      assert_eq(entry.max_age(), 10)
      assert_eq(entry.age(5000), 5)
    }
    _ => fail("expected a fresh hit")
  }
  // One second past the lifetime the entry is stale rather than gone: it is
  // still useful for a conditional request.
  match cache.lookup("a", "/t", 10001) {
    Stale(_) => ()
    _ => fail("expected a stale hit")
  }
}

///|
test "cache: a response without Max-Age is fresh for sixty seconds" {
  let cache = Cache::new()
  assert_true(cache.store("a", "/t", content_reply("x", "T1", -1), 0))
  match cache.lookup("a", "/t", 59000) {
    Fresh(entry) => assert_eq(entry.max_age(), DEFAULT_MAX_AGE)
    _ => fail("expected the RFC 7252 default lifetime")
  }
  match cache.lookup("a", "/t", 60001) {
    Stale(_) => ()
    _ => fail("expected the default lifetime to expire")
  }
}

///|
test "cache: Max-Age 0 forbids storing" {
  let cache = Cache::new()
  assert_false(cache.store("a", "/t", content_reply("x", "T1", 0), 0))
  match cache.lookup("a", "/t", 0) {
    Miss => ()
    _ => fail("a Max-Age of 0 must not be cached")
  }
}

///|
test "cache: only 2.05 with a body is stored" {
  let cache = Cache::new()
  let not_found = @wire.Message::new(@wire.Ack, @wire.Code::not_found(), 1, b"")
  assert_false(cache.store("a", "/t", not_found, 0))
  let empty = @wire.Message::new(@wire.Ack, @wire.Code::content(), 1, b"")
  assert_false(cache.store("a", "/t", empty, 0))
  assert_eq(cache.len(), 0)
}

///|
test "cache: revalidation with 2.03 keeps the body and restarts the clock" {
  let cache = Cache::new()
  assert_true(cache.store("a", "/t", content_reply("21.5 C", "T1", 10), 0))
  let valid = @wire.Message::new(
      @wire.Ack,
      @wire.Code::valid(),
      0x2002,
      b"\x01\x02",
    )
    .add_option(@wire.CoapOption::new(@wire.OPT_ETAG, @utf8.encode("T1")))
    .add_option(@wire.CoapOption::uint(@wire.OPT_MAX_AGE, 30))
  assert_true(cache.revalidate("a", "/t", valid, 20000))
  match cache.lookup("a", "/t", 25000) {
    Fresh(entry) => {
      assert_eq(@utf8.decode_lossy(entry.payload()[:]), "21.5 C")
      assert_eq(entry.stored_at(), 20000)
      assert_eq(entry.max_age(), 30)
    }
    _ => fail("2.03 must refresh the entry in place")
  }
}

///|
test "cache: a 2.05 during revalidation replaces the body" {
  let cache = Cache::new()
  assert_true(cache.store("a", "/t", content_reply("21.5 C", "T1", 10), 0))
  assert_true(
    cache.revalidate("a", "/t", content_reply("22.0 C", "T2", 10), 11000),
  )
  match cache.lookup("a", "/t", 11000) {
    Fresh(entry) => {
      assert_eq(@utf8.decode_lossy(entry.payload()[:]), "22.0 C")
      assert_eq(@wire.hex_encode(entry.etag()), "5432")
    }
    _ => fail("the new representation must be stored")
  }
}

///|
test "cache: a failed revalidation drops the entry" {
  let cache = Cache::new()
  assert_true(cache.store("a", "/t", content_reply("21.5 C", "T1", 10), 0))
  let failed = @wire.Message::new(
    @wire.Ack,
    @wire.Code::precondition_failed(),
    0x2003,
    b"\x01\x02",
  ).with_payload(@utf8.encode("gone"))
  assert_false(cache.revalidate("a", "/t", failed, 11000))
  match cache.lookup("a", "/t", 11000) {
    Miss => ()
    _ => fail("an error must not leave a stale body behind")
  }
}

///|
test "cache: entries are keyed by peer as well as path" {
  let cache = Cache::new()
  assert_true(cache.store("a", "/t", content_reply("from a", "T1", 10), 0))
  assert_true(cache.store("b", "/t", content_reply("from b", "T2", 10), 0))
  match cache.lookup("a", "/t", 1000) {
    Fresh(entry) => assert_eq(@utf8.decode_lossy(entry.payload()[:]), "from a")
    _ => fail("peer a must see its own body")
  }
  match cache.lookup("b", "/t", 1000) {
    Fresh(entry) => assert_eq(@utf8.decode_lossy(entry.payload()[:]), "from b")
    _ => fail("peer b must see its own body")
  }
}

///|
test "cache: the least recently used entry is evicted first" {
  let cache = Cache::with_capacity(2)
  assert_true(cache.store("a", "/one", content_reply("1", "T1", 60), 0))
  assert_true(cache.store("a", "/two", content_reply("2", "T2", 60), 0))
  // Touch /one so that /two becomes the oldest.
  let _ = cache.lookup("a", "/one", 1000)
  assert_true(cache.store("a", "/three", content_reply("3", "T3", 60), 2000))
  assert_eq(cache.len(), 2)
  match cache.lookup("a", "/one", 2000) {
    Fresh(_) => ()
    _ => fail("/one was touched and must survive")
  }
  match cache.lookup("a", "/two", 2000) {
    Miss => ()
    _ => fail("/two was the least recently used and must be gone")
  }
  match cache.lookup("a", "/three", 2000) {
    Fresh(_) => ()
    _ => fail("/three must be present")
  }
}

///|
test "cache: a stale entry contributes its ETag to the next request" {
  let cache = Cache::new()
  assert_true(cache.store("a", "/t", content_reply("21.5 C", "T1", 10), 0))
  let entry = match cache.lookup("a", "/t", 5000) {
    Fresh(entry) => entry
    _ => abort("expected a hit")
  }
  let request = @wire.Message::new(@wire.Con, @wire.Code::get(), 7, b"").set_uri_path(
    "/t",
  )
  let conditional = with_validator(request, entry)
  assert_eq(
    @wire.hex_encode(conditional.option(@wire.OPT_ETAG).unwrap().value()),
    "5431",
  )
}

///|
test "cache: invalidate and clear" {
  let cache = Cache::new()
  assert_true(cache.store("a", "/t", content_reply("x", "T1", 60), 0))
  assert_true(cache.invalidate("a", "/t"))
  assert_false(cache.invalidate("a", "/t"))
  assert_eq(cache.len(), 0)
  assert_true(cache.store("a", "/t", content_reply("x", "T1", 60), 0))
  cache.clear()
  assert_eq(cache.len(), 0)
}
