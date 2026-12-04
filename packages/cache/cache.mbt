///|
/// Default freshness lifetime when a response carries no Max-Age option.
/// RFC 7252 section 5.10.5 makes that 60 seconds, and it is a value rather than
/// an assumption of "forever", so a peer that says nothing is revalidated
/// within a minute.
pub const DEFAULT_MAX_AGE : Int32 = 60

///|
/// One cached representation.
///
/// The key is the peer plus the path rather than the path alone: two devices
/// can expose `/config` with completely different bodies, and a cache that
/// merges them hands one device the other's state.
pub struct Entry {
  peer : String
  path : String
  payload : Bytes
  etag : Bytes
  content_format : Int32
  stored_at : Int32
  max_age : Int32
}

///|
/// The stored body.
pub fn Entry::payload(self : Entry) -> Bytes {
  self.payload
}

///|
/// The validator to send back in `If-Match` or in the ETag option of a
/// revalidation request.  Empty when the server sent no ETag, in which case the
/// entry can only be refreshed by refetching it.
pub fn Entry::etag(self : Entry) -> Bytes {
  self.etag
}

///|
/// Content format of the stored body, or -1 when the response declared none.
pub fn Entry::content_format(self : Entry) -> Int32 {
  self.content_format
}

///|
/// Freshness lifetime the server granted, in seconds.
pub fn Entry::max_age(self : Entry) -> Int32 {
  self.max_age
}

///|
/// When the entry was stored or last validated.
pub fn Entry::stored_at(self : Entry) -> Int32 {
  self.stored_at
}

///|
/// Age of the entry at `now`, in seconds.
pub fn Entry::age(self : Entry, now : Int32) -> Int32 {
  let age = (now - self.stored_at) / 1000
  if age < 0 {
    0
  } else {
    age
  }
}

///|
/// True while the entry is still usable without contacting the server.
pub fn Entry::is_fresh(self : Entry, now : Int32) -> Bool {
  self.age(now) < self.max_age
}

///|
/// What the cache knows about a request.
pub enum Lookup {
  /// Usable as is: answer from the cache.
  Fresh(Entry)
  /// Held but expired: send a conditional request and revalidate.
  Stale(Entry)
  /// Nothing held.
  Miss
}

///|
/// A bounded client-side cache of representations (RFC 7252 section 5.6).
///
/// It stores the *whole* representation, which matters here because a body can
/// arrive as Block2 fragments: the caller hands the reassembled bytes in, and
/// every later lookup is served from one entry instead of replaying the block
/// sequence.  Entries are evicted least-recently-used first, so a device that
/// polls ten resources keeps the one it actually reads.
pub struct Cache {
  capacity : Int32
  mut entries : Array[Entry]
}

///|
/// A cache of eight representations, enough for the handful of resources a
/// constrained device polls and small enough that its memory is predictable.
pub fn Cache::new() -> Cache {
  { capacity: 8, entries: [], }
}

///|
/// A cache holding at most `capacity` representations.
pub fn Cache::with_capacity(capacity : Int32) -> Cache {
  { capacity, entries: [], }
}

///|
/// How many representations are held right now.
pub fn Cache::len(self : Cache) -> Int32 {
  self.entries.length().to_int()
}

///|
/// The configured limit.
pub fn Cache::capacity(self : Cache) -> Int32 {
  self.capacity
}

///|
/// Store a response, if it is cacheable.
///
/// Only `2.05 Content` with a body is stored, and `Max-Age: 0` explicitly
/// forbids keeping it.  Both rules come from RFC 7252 section 5.6: a cache must
/// not invent freshness the server did not grant.
pub fn Cache::store(
  self : Cache,
  peer : String,
  path : String,
  reply : @wire.Message,
  now : Int32,
) -> Bool {
  if reply.code().bits() != @wire.Code::content().bits() {
    return false
  }
  let payload = reply.payload()
  if payload.length() == 0 {
    return false
  }
  let max_age = match reply.uint_option(@wire.OPT_MAX_AGE) {
    Some(value) => value
    None => DEFAULT_MAX_AGE
  }
  if max_age <= 0 {
    return false
  }
  let entry : Entry = {
    peer,
    path,
    payload,
    etag: match reply.option(@wire.OPT_ETAG) {
      Some(opt) => opt.value()
      None => Bytes::from_array([])
    },
    content_format: match reply.uint_option(@wire.OPT_CONTENT_FORMAT) {
      Some(value) => value
      None => -1
    },
    stored_at: now,
    max_age,
  }
  self.remember(entry)
  true
}

///|
/// Apply the answer to a revalidation (RFC 7252 section 5.10.6).
///
/// `2.03 Valid` means the held body is still current, so only its timestamp and
/// lifetime change.  A fresh `2.05` replaces the body outright.  Anything else,
/// an error in particular, drops the entry: keeping a body the server refused to
/// confirm is how a stale reading survives forever.
pub fn Cache::revalidate(
  self : Cache,
  peer : String,
  path : String,
  reply : @wire.Message,
  now : Int32,
) -> Bool {
  let code = reply.code().bits()
  if code == @wire.Code::valid().bits() {
    for i in 0..<self.entries.length().to_int() {
      let entry = self.entries[i]
      if entry.peer == peer && entry.path == path {
        let max_age = match reply.uint_option(@wire.OPT_MAX_AGE) {
          Some(value) => value
          None => DEFAULT_MAX_AGE
        }
        let refreshed : Entry = {
          peer: entry.peer,
          path: entry.path,
          payload: entry.payload,
          etag: entry.etag,
          content_format: entry.content_format,
          stored_at: now,
          max_age,
        }
        self.touch(i, refreshed)
        return true
      }
    }
    return false
  }
  if self.store(peer, path, reply, now) {
    return true
  }
  ignore(self.invalidate(peer, path))
  false
}

///|
/// Look a representation up and move it to the most-recently-used end.
pub fn Cache::lookup(
  self : Cache,
  peer : String,
  path : String,
  now : Int32,
) -> Lookup {
  for i in 0..<self.entries.length().to_int() {
    let entry = self.entries[i]
    if entry.peer == peer && entry.path == path {
      self.touch(i, entry)
      if entry.is_fresh(now) {
        return Fresh(entry)
      }
      return Stale(entry)
    }
  }
  Miss
}

///|
/// Forget one representation.  Returns whether anything was dropped.
pub fn Cache::invalidate(self : Cache, peer : String, path : String) -> Bool {
  let kept : Array[Entry] = []
  let mut dropped = false
  for entry in self.entries {
    if entry.peer == peer && entry.path == path {
      dropped = true
    } else {
      kept.push(entry)
    }
  }
  self.entries = kept
  dropped
}

///|
/// Drop everything, e.g. after the endpoint changed identity.
pub fn Cache::clear(self : Cache) -> Unit {
  self.entries = []
}

///|
/// Add the stored ETag to an outgoing request so the server can answer
/// `2.03 Valid` instead of the body.  Only meaningful for a stale entry; a
/// fresh one never needs the round trip.
pub fn with_validator(request : @wire.Message, entry : Entry) -> @wire.Message {
  if entry.etag.length() == 0 {
    return request
  }
  request.add_option(@wire.CoapOption::new(@wire.OPT_ETAG, entry.etag))
}

///|
/// Put an entry at the most-recently-used end, replacing any entry with the
/// same key, and evict from the other end when the limit is exceeded.
fn Cache::remember(self : Cache, entry : Entry) -> Unit {
  let kept : Array[Entry] = []
  for item in self.entries {
    if !(item.peer == entry.peer && item.path == entry.path) {
      kept.push(item)
    }
  }
  kept.push(entry)
  let excess = kept.length().to_int() - self.capacity.to_int()
  if excess <= 0 {
    self.entries = kept
    return
  }
  let trimmed : Array[Entry] = []
  for i in excess..<kept.length().to_int() {
    trimmed.push(kept[i])
  }
  self.entries = trimmed
}

///|
/// Replace the entry at `index` with `entry` and move it to the MRU end.
fn Cache::touch(self : Cache, index : Int32, entry : Entry) -> Unit {
  let kept : Array[Entry] = []
  for i in 0..<self.entries.length().to_int() {
    if i != index {
      kept.push(self.entries[i])
    }
  }
  kept.push(entry)
  self.entries = kept
}
