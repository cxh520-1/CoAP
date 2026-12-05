///|
/// Options that this endpoint understands.  Unrecognised *critical* options
/// (odd numbers) must be answered with `4.02 Bad Option` per RFC 7252 section
/// 5.4.1, while elective ones may be ignored.
fn is_known_option(number : Int32) -> Bool {
  match number {
    @wire.OPT_IF_MATCH
    | @wire.OPT_URI_HOST
    | @wire.OPT_ETAG
    | @wire.OPT_IF_NONE_MATCH
    | @wire.OPT_OBSERVE
    | @wire.OPT_URI_PORT
    | @wire.OPT_OSCORE
    | @wire.OPT_URI_PATH
    | @wire.OPT_CONTENT_FORMAT
    | @wire.OPT_URI_QUERY
    | @wire.OPT_ACCEPT
    | @wire.OPT_BLOCK2
    | @wire.OPT_BLOCK1
    | @wire.OPT_SIZE1
    | @wire.OPT_SIZE2 => true
    _ => false
  }
}

///|
/// First unrecognised critical option in the message, if any.
pub fn unknown_critical_option(msg : @wire.Message) -> Int32? {
  for opt in msg.options() {
    if opt.number() % 2 == 1 && !is_known_option(opt.number()) {
      return Some(opt.number())
    }
  }
  None
}

///|
/// How many confirmable exchanges the server remembers for duplicate
/// suppression.
///
/// RFC 7252 section 4.5 says a recipient must process a retransmitted
/// confirmable request only once and answer every copy with the same response.
/// A retransmission is recognised here by *the request being byte identical and
/// coming from the same peer*, so the cache needs no clock and can never replay
/// a different request by mistake; a message id that is reused for a genuinely
/// new request is simply treated as new.  The cache is a bounded ring because a
/// device serves a handful of peers, not a million.
pub const EXCHANGE_CACHE_SIZE : Int32 = 32

///|
/// One remembered exchange: the exact request bytes and the reply that was
/// sent for them.
struct CachedExchange {
  peer : String
  request : Bytes
  reply : @wire.Message
}

///|
/// A partial Block1 upload, keyed by peer and path so that two devices can
/// upload to the same resource at the same time.
struct PendingUpload {
  key : String
  assembler : @blockwise.Block1Assembler
}

///|
/// The CoAP server: a resource tree, an observer registry, per-peer upload
/// state and the surprise-free defaults a device actually needs.
///
/// The server is Sans-IO.  `handle` takes a decoded request and returns the
/// message to put on the wire, so the same logic runs under UDP, over a TCP
/// stream, or inside a unit test with no sockets at all.
pub struct Server {
  mut resources : Array[Resource]
  registry : @observe.Registry
  max_body : Int32
  preferred_szx : Int32
  mut uploads : Array[PendingUpload]
  mut exchange_cache : Array[CachedExchange]
}

///|
/// An empty server: no resources yet, a 64 KiB request-body cap, and 1024-byte blocks as the preferred size.
pub fn Server::new() -> Server {
  {
    resources: [],
    registry: @observe.Registry::new(),
    // 64 KiB is the Size1 ceiling most constrained devices advertise.
    max_body: 65536,
    // 1024 byte blocks fit in a 1280 byte IPv6 MTU without fragmentation.
    preferred_szx: 6,
    uploads: [],
    exchange_cache: [],
  }
}

///|
/// A copy whose request bodies are capped at `max_body` bytes.  A body that declares more than that in Size1 is answered `4.13` before the first block arrives.
pub fn Server::with_max_body(self : Server, max_body : Int32) -> Server {
  {
    resources: self.resources,
    registry: self.registry,
    max_body,
    preferred_szx: self.preferred_szx,
    uploads: self.uploads,
    exchange_cache: self.exchange_cache,
  }
}

///|
/// A copy that prefers this block size class when serving representations.  The default, 6, is 1024 bytes, which fits a 1280-byte IPv6 MTU without fragmentation.
pub fn Server::with_preferred_szx(self : Server, szx : Int32) -> Server {
  {
    resources: self.resources,
    registry: self.registry,
    max_body: self.max_body,
    preferred_szx: szx,
    uploads: self.uploads,
    exchange_cache: self.exchange_cache,
  }
}

///|
/// Add or replace a resource.  Replacing keeps the observer list, which is what
/// a firmware update of a resource definition needs.
pub fn Server::add(self : Server, resource : Resource) -> Unit {
  let kept : Array[Resource] = []
  for existing in self.resources {
    if existing.path() != resource.path() {
      kept.push(existing)
    }
  }
  kept.push(resource)
  self.resources = kept
}

///|
/// Every resource in the tree, in registration order.
pub fn Server::resources(self : Server) -> Array[Resource] {
  self.resources
}

///|
/// The resource at `path`, or `None` when nothing is registered there.
pub fn Server::resource(self : Server, path : String) -> Resource? {
  for res in self.resources {
    if res.path() == path {
      return Some(res)
    }
  }
  None
}

///|
/// CoRE Link Format document for `/.well-known/core` (RFC 6690).
pub fn Server::link_format(self : Server) -> String {
  let buf = @buffer.Buffer(capacity=256)
  let mut first = true
  for res in self.resources {
    if !first {
      buf.write_utf8(",")
    }
    buf.write_utf8(res.to_link())
    first = false
  }
  @utf8.decode_lossy(buf.to_bytes()[:])
}

///|
/// CoRE Link Format document filtered by the query of a discovery request
/// (RFC 6690 section 4.1): `href` matches a path prefix, `rt`, `if` and `ct`
/// match the corresponding attribute, and a trailing `*` turns any of them into
/// a prefix match.  Unknown search attributes are ignored, which is what lets a
/// client add private ones without breaking discovery.
pub fn Server::discovery(self : Server, query : String) -> String {
  let filters = search_filters(query)
  let buf = @buffer.Buffer(capacity=256)
  let mut first = true
  for res in self.resources {
    if !resource_matches(res, filters) {
      continue
    }
    if !first {
      buf.write_utf8(",")
    }
    buf.write_utf8(res.to_link())
    first = false
  }
  @utf8.decode_lossy(buf.to_bytes()[:])
}

///|
/// Split `rt=temperature-c&if=sensor` into key/value pairs.
fn search_filters(query : String) -> Array[(String, String)] {
  let out : Array[(String, String)] = []
  if query.length() == 0 {
    return out
  }
  for part in query.split("&") {
    let text = part.to_owned()
    match text.split("=").collect() {
      [key, value] => out.push((key.to_owned(), value.to_owned()))
      [key] => out.push((key.to_owned(), ""))
      _ => ()
    }
  }
  out
}

///|
/// Attribute match with the optional trailing wildcard of RFC 6690 section 4.1.
fn query_match(candidate : String, wanted : String) -> Bool {
  if wanted.length() == 0 {
    return true
  }
  let (text, wildcard) = strip_star(wanted)
  if wildcard {
    candidate.has_prefix(text[:])
  } else {
    candidate == text
  }
}

///|
/// Drop one trailing `*` and report whether it was there.
fn strip_star(text : String) -> (String, Bool) {
  let chars = text.to_array()
  let n = chars.length().to_int()
  if n == 0 {
    return (text, false)
  }
  if chars[n - 1] != '*' {
    return (text, false)
  }
  let buf = @buffer.Buffer(capacity=16)
  for i in 0..<(n - 1) {
    buf.write_char_utf8(chars[i])
  }
  (@utf8.decode_lossy(buf.to_bytes()[:]), true)
}

///|
fn resource_matches(res : Resource, filters : Array[(String, String)]) -> Bool {
  for pair in filters {
    let key = pair.0
    let value = pair.1
    let hit = match key {
      "href" => query_match(res.path(), value)
      "rt" => query_match(res.resource_type(), value)
      "if" => query_match(res.interfaces(), value)
      "ct" => query_match(res.content_format_text(), value)
      _ => true
    }
    if !hit {
      return false
    }
  }
  true
}

///|
/// Handle one decoded request and return the message to send back, or `None`
/// when nothing should be sent (a NON request whose response would be empty,
/// or a message that is not a request at all).
pub fn Server::handle(
  self : Server,
  remote : String,
  msg : @wire.Message,
) -> @wire.Message? {
  if msg.typ() == @wire.Rst {
    // RFC 7641 section 3.6: a Reset answering a notification cancels the
    // subscription that the token belongs to, and nothing is sent back.
    self.registry.unsubscribe_token(remote, msg.token()) |> ignore
    return None
  }
  if !msg.code().is_request() {
    return None
  }
  let fingerprint = match msg.encode() {
    Ok(bytes) => bytes
    Err(_) => Bytes::from_array([])
  }
  let confirmable = msg.typ() == @wire.Con
  if confirmable && fingerprint.length() > 0 {
    match self.cached_exchange(remote, fingerprint) {
      Some(reply) => return Some(reply)
      None => ()
    }
  }
  match self.respond(remote, msg) {
    None => None
    Some(reply) =>
      if suppressed(msg, reply.code()) {
        // RFC 7967: the client declared itself uninterested in this class of
        // response.  A NON request simply gets nothing back; a CON request
        // still needs an empty ACK, because otherwise the client retransmits
        // until it gives up, and an empty ACK belongs to no response class at
        // all, so it does not contradict the request.
        if confirmable {
          let ack = @wire.Message::new(
            @wire.Ack,
            @wire.Code::empty_message(),
            msg.message_id(),
            b"",
          )
          if fingerprint.length() > 0 {
            self.remember_exchange(remote, fingerprint, ack)
          }
          Some(ack)
        } else {
          None
        }
      } else {
        Some(self.finish(remote, fingerprint, confirmable, msg, reply))
      }
  }
}

///|
/// Handle one request that arrived over a reliable transport, RFC 8323.
///
/// `handle` above is the datagram entry point: it answers with `Ack`, mirrors
/// the request's message id, keeps a small cache so a retransmitted request
/// gets the cached answer instead of running the handler twice, and turns a
/// suppressed `No-Response` `CON` into an empty ACK.  None of that survives a
/// reliable transport.  There is no type and no message id on the wire, the
/// transport already guarantees delivery, and there is no ACK to send when a
/// response is suppressed — RFC 7967 section 2.3 makes suppression plain
/// silence there.  So this path keeps the dispatch rules and drops the
/// datagram-only machinery.
pub fn Server::handle_reliable(
  self : Server,
  remote : String,
  msg : @wire.Message,
) -> @wire.Message? {
  if msg.typ() == @wire.Rst {
    // RFC 8323 section 3.6: Reset has no meaning on a reliable transport.
    return None
  }
  if !msg.code().is_request() {
    // A response arriving at a server belongs to a connection the core does
    // not track; the connection layer classifies it before this point.
    return None
  }
  match self.respond(remote, msg) {
    None => None
    Some(reply) =>
      if suppressed(msg, reply.code()) {
        None
      } else {
        Some(self.build_reply(msg, reply, reliable=true))
      }
  }
}

///|
/// Whether the request's No-Response option asks for this class to be dropped
/// (RFC 7967 section 2.1).
///
/// The value is a bitmap: bit `n-1` set means "not interested in `n.xx`", so
/// 2 covers 2.xx, 8 covers 4.xx and 16 covers 5.xx.  An absent option, or the
/// value 0, means the client is interested in everything.
pub fn suppressed(request : @wire.Message, code : @wire.Code) -> Bool {
  let value = match request.uint_option(@wire.OPT_NO_RESPONSE) {
    None => return false
    Some(value) => value
  }
  if value == 0 {
    return false
  }
  let class_ = code.class_()
  if class_ < 2 || class_ > 5 {
    return false
  }
  (value & (1 << (class_ - 1))) != 0
}

///|
/// Build the reply for a request that was actually processed, and remember it
/// when it can be retransmitted to.
fn Server::finish(
  self : Server,
  remote : String,
  fingerprint : Bytes,
  confirmable : Bool,
  request : @wire.Message,
  reply : Response,
) -> @wire.Message {
  let built = self.build_reply(request, reply)
  if confirmable && fingerprint.length() > 0 {
    self.remember_exchange(remote, fingerprint, built)
  }
  built
}

///|
/// The reply already produced for exactly these request bytes, if any.
fn Server::cached_exchange(
  self : Server,
  remote : String,
  request : Bytes,
) -> @wire.Message? {
  for item in self.exchange_cache {
    if item.peer == remote && @crypto.same(item.request, request) {
      return Some(item.reply)
    }
  }
  None
}

///|
/// Remember one exchange, keeping the cache within `EXCHANGE_CACHE_SIZE`
/// entries.  The oldest entry is dropped first.
fn Server::remember_exchange(
  self : Server,
  remote : String,
  request : Bytes,
  reply : @wire.Message,
) -> Unit {
  let kept : Array[CachedExchange] = []
  for item in self.exchange_cache {
    if !(item.peer == remote && @crypto.same(item.request, request)) {
      kept.push(item)
    }
  }
  kept.push({ peer: remote, request, reply, })
  let excess = kept.length().to_int() - EXCHANGE_CACHE_SIZE.to_int()
  if excess <= 0 {
    self.exchange_cache = kept
    return
  }
  let trimmed : Array[CachedExchange] = []
  for i in excess..<kept.length().to_int() {
    trimmed.push(kept[i])
  }
  self.exchange_cache = trimmed
}

///|
/// Decode, dispatch, encode.  Convenience for the demo and for the tests that
/// exercise the wire format end to end.
pub fn Server::handle_wire(
  self : Server,
  remote : String,
  datagram : Bytes,
) -> Result[Bytes?, @wire.DecodeError] {
  let msg = match @wire.Message::decode(datagram) {
    Ok(m) => m
    Err(err) => return Err(err)
  }
  match self.handle(remote, msg) {
    None => Ok(None)
    Some(reply) =>
      match reply.encode() {
        Ok(bytes) => Ok(Some(bytes))
        Err(err) => abort("encoded reply is invalid: \{err}")
      }
  }
}

///|
/// Dispatch a request to a handler, applying the cross-cutting rules first:
/// critical options, discovery, block-wise upload, observe registration.
fn Server::respond(
  self : Server,
  remote : String,
  msg : @wire.Message,
) -> Response? {
  match unknown_critical_option(msg) {
    Some(number) =>
      return Some(
        Response::error(
          @wire.Code::bad_option(),
          "unknown critical option \{number}",
        ),
      )
    None => ()
  }
  let path = msg.uri_path()
  if path == "/.well-known/core" {
    // The discovery document is a representation like any other, so it takes
    // the same ETag and the same 2.03 validation as a resource body.
    let reply = Response::content(
      @wire.CT_LINK_FORMAT,
      @utf8.encode(self.discovery(msg.uri_query())),
    )
    return Some(conditional_get(msg, reply))
  }
  let resource = match self.resource(path) {
    Some(res) => res
    None =>
      return Some(
        Response::error(@wire.Code::not_found(), "no resource at \{path}"),
      )
  }
  // RFC 7252 section 5.9.2: a method the resource does not implement is
  // answered 4.05 before anything is buffered and before the handler runs, so
  // a DELETE cannot be mistaken for a read just because the handler ignores
  // the method.
  if !resource.allows(msg.code().bits()) {
    return Some(
      Response::error(
        @wire.Code::method_not_allowed(),
        "method not allowed on \{path}",
      ),
    )
  }
  // RFC 7252 section 5.10.4: a representation is only acceptable when its
  // Content-Format is one the client asked for.  A resource that declares no
  // format has nothing to compare against, so Accept is ignored there.
  let declared = resource.content_format()
  if declared >= 0 {
    let wanted = msg.options_of(@wire.OPT_ACCEPT)
    if wanted.length() > 0 {
      let mut acceptable = false
      for opt in wanted {
        match opt.uint_value() {
          Some(value) => if value == declared { acceptable = true }
          None => ()
        }
      }
      if !acceptable {
        return Some(
          Response::error(
            @wire.Code::not_acceptable(),
            "only content format \{declared} is available at \{path}",
          ),
        )
      }
    }
  }
  // RFC 7959 section 2.9.3: a Size1 above what this endpoint accepts is
  // rejected before the first fragment is stored, and the 4.13 reply tells the
  // client the largest body that would be accepted.
  match msg.uint_option(@wire.OPT_SIZE1) {
    Some(declared) =>
      if declared > self.max_body {
        return Some(
          Response::error(
            @wire.Code::request_entity_too_large(),
            "Size1 \{declared} exceeds \{self.max_body}",
          ).with_option(@wire.CoapOption::uint(@wire.OPT_SIZE1, self.max_body)),
        )
      }
    None => ()
  }
  // Uploads: a Block1 request carries a fragment of a larger body.
  let mut request = Request::new(msg, path, remote)
  match @blockwise.Block::from_message(msg, @wire.OPT_BLOCK1) {
    Ok(None) => ()
    Ok(Some(block)) =>
      match self.accept_upload(remote, path, block, msg.payload()) {
        // The fragment was stored but the body is still incomplete: answer
        // 2.31 Continue and echo the block number that was accepted.
        Ok(None) =>
          return Some(
            Response::new(@wire.Code::continue_()).with_option(
              block.ack().to_option(@wire.OPT_BLOCK1),
            ),
          )
        Ok(Some(full)) =>
          request = Request::new(msg.with_payload(full), path, remote)
        Err(err) => {
          let (code, expected) = match err {
            @blockwise.UnexpectedBlock(expected, _) =>
              (@wire.Code::request_entity_incomplete(), expected)
            @blockwise.PayloadTooLarge(_, _) =>
              (@wire.Code::request_entity_too_large(), block.num())
            _ => (@wire.Code::bad_option(), block.num())
          }
          // RFC 7959 section 2.9.2: the 4.08 response carries the block number
          // the server expects next, which is how the client resynchronises.
          let hint = @blockwise.Block::new(expected, false, block.szx())
          let mut response = Response::error(code, "\{err}").with_option(
            hint.to_option(@wire.OPT_BLOCK1),
          )
          if code.bits() == @wire.Code::request_entity_too_large().bits() {
            response = response.with_option(
              @wire.CoapOption::uint(@wire.OPT_SIZE1, self.max_body),
            )
          }
          return Some(response)
        }
      }
    Err(err) => return Some(Response::error(@wire.Code::bad_option(), "\{err}"))
  }
  // Write methods are conditional (RFC 7252 section 5.10.8): the precondition
  // is checked against the representation that is current now, before the
  // handler runs, so a stale writer cannot silently overwrite a fresher value.
  let verb = msg.code().bits()
  if verb == @wire.Code::put().bits() || verb == @wire.Code::post().bits() {
    match precondition(remote, resource, msg) {
      Some(failure) => return Some(failure)
      None => ()
    }
  }
  let is_get = verb == @wire.Code::get().bits()
  // Observe registration is only meaningful for GET on an observable resource.
  let action = @observe.request_action(msg)
  if is_get && resource.observable() {
    match action {
      @observe.Register => {
        let seq = self.registry.subscribe(path, remote, msg.token(), 0)
        let reply = conditional_get(msg, resource.handle(request))
        return Some(
          reply.with_option(@wire.CoapOption::uint(@wire.OPT_OBSERVE, seq)),
        )
      }
      @observe.Deregister => {
        self.registry.unsubscribe(path, remote, msg.token()) |> ignore
        return Some(conditional_get(msg, resource.handle(request)))
      }
      @observe.NotObserved => ()
    }
  }
  let reply = resource.handle(request)
  if is_get {
    Some(conditional_get(msg, reply))
  } else {
    Some(reply)
  }
}

///|
/// Representation tag: the first four bytes of SHA-256 over the payload.  Four
/// bytes is inside the 1..8 bytes RFC 7252 section 5.10.6 allows, and the tag
/// changes as soon as one byte of the representation changes.
pub fn etag_of(payload : Bytes) -> Bytes {
  @wire.slice_bytes(@crypto.sha256(payload), 0, 4)
}

///|
/// Conditional GET (RFC 7252 section 5.10.6): when one of the request's ETag
/// options equals the tag of the representation that would be sent, the client
/// already holds a fresh copy, so the answer is `2.03 Valid` without a payload.
/// Block-wise reads still get the fragment, because validation is defined for
/// the whole representation rather than for one block.
fn conditional_get(request : @wire.Message, reply : Response) -> Response {
  if !reply.code().is_success() {
    return reply
  }
  let tag = etag_of(reply.payload())
  let etag = @wire.CoapOption::new(@wire.OPT_ETAG, tag)
  let asked = request.options_of(@wire.OPT_ETAG)
  if asked.length() > 0 && !request.has_option(@wire.OPT_BLOCK2) {
    for candidate in asked {
      if @crypto.same(candidate.value(), tag) {
        return Response::new(@wire.Code::valid()).with_option(etag)
      }
    }
  }
  reply.with_option(etag)
}

///|
/// Evaluate If-Match / If-None-Match of an unsafe request (RFC 7252 section
/// 5.10.8).  The resource tree of this library is static, so a resource that
/// was found always exists: `If-None-Match` therefore always fails here, which
/// is exactly the "create only if it does not exist" rule.
fn precondition(
  remote : String,
  resource : Resource,
  msg : @wire.Message,
) -> Response? {
  if msg.has_option(@wire.OPT_IF_NONE_MATCH) {
    return Some(
      Response::error(
        @wire.Code::precondition_failed(),
        "If-None-Match: \{resource.path()} already exists",
      ),
    )
  }
  let tags = msg.options_of(@wire.OPT_IF_MATCH)
  if tags.length() == 0 {
    return None
  }
  let current = representation_etag(remote, resource)
  for tag in tags {
    if @crypto.same(tag.value(), current) {
      return None
    }
  }
  Some(
    Response::error(
      @wire.Code::precondition_failed(),
      "If-Match does not match the current representation",
    ),
  )
}

///|
/// Tag of what the resource would answer a GET with right now.
fn representation_etag(remote : String, resource : Resource) -> Bytes {
  let probe = @wire.Message::new(
    @wire.Con,
    @wire.Code::get(),
    0,
    Bytes::from_array([]),
  ).set_uri_path(resource.path())
  etag_of(
    resource.handle(Request::new(probe, resource.path(), remote)).payload(),
  )
}

///|
/// Feed one Block1 fragment.  Returns `Some(body)` once the last fragment
/// arrived, `None` while more are expected, or an error that maps onto
/// `4.08` / `4.13`.
fn Server::accept_upload(
  self : Server,
  remote : String,
  path : String,
  block : @blockwise.Block,
  payload : Bytes,
) -> Result[Bytes?, @blockwise.BlockError] {
  let key = "\{remote}|\{path}"
  let mut index = -1
  for i in 0..<self.uploads.length().to_int() {
    if self.uploads[i].key == key {
      index = i
    }
  }
  if index < 0 {
    if block.offset() != 0 {
      return Err(@blockwise.UnexpectedBlock(0, block.num()))
    }
    self.uploads.push({
      key,
      assembler: @blockwise.Block1Assembler::new(block.szx(), self.max_body),
    })
    index = self.uploads.length().to_int() - 1
  }
  let assembler = self.uploads[index].assembler
  let status = assembler.push(block, payload)
  match status {
    Err(err) => {
      // A failed upload must not leave a half filled buffer behind.
      let kept : Array[PendingUpload] = []
      for i in 0..<self.uploads.length().to_int() {
        if i != index {
          kept.push(self.uploads[i])
        }
      }
      self.uploads = kept
      Err(err)
    }
    Ok(@blockwise.AwaitingMore) => Ok(None)
    Ok(@blockwise.Complete(body)) => {
      let kept : Array[PendingUpload] = []
      for i in 0..<self.uploads.length().to_int() {
        if i != index {
          kept.push(self.uploads[i])
        }
      }
      self.uploads = kept
      Ok(Some(body))
    }
  }
}

///|
/// Turn a handler response into a wire message: match the request's message
/// type, reuse its token, and apply Block2 when the body does not fit one
/// block.
///
/// `reliable` is set for RFC 8323 transports, where neither the type nor the
/// message id exists on the wire.  The reply then carries `Non` and id zero,
/// which is what the peer expects to decode: the token is the only field that
/// correlates a response with its request there.
fn Server::build_reply(
  self : Server,
  request : @wire.Message,
  reply : Response,
  reliable~ : Bool = false,
) -> @wire.Message {
  let typ = if reliable {
    @wire.Non
  } else {
    match request.typ() {
      @wire.Con => @wire.Ack
      _ => @wire.Non
    }
  }
  let message_id = if reliable { 0 } else { request.message_id() }
  let mut out = @wire.Message::new(
    typ,
    reply.code(),
    message_id,
    request.token(),
  )
  for opt in reply.options() {
    out = out.add_option(opt)
  }
  let body = reply.payload()
  let body_len = body.length().to_int()
  let requested = match
    @blockwise.Block::from_message(request, @wire.OPT_BLOCK2) {
    Ok(block) => block
    Err(_) => None
  }
  let mut payload = body
  match requested {
    Some(block) => {
      // Honour the client's NUM but cap SZX at what this server prefers.
      let szx = if block.szx() > self.preferred_szx {
        self.preferred_szx
      } else {
        block.szx()
      }
      let wanted_offset = block.offset()
      let num = wanted_offset / (1 << (szx + 4))
      let effective = @blockwise.Block::new(num, false, szx)
      if @blockwise.block2_out_of_range(body, effective) {
        return out
          .with_code(@wire.Code::bad_option())
          .with_payload(
            @utf8.encode("block \{num} is past the end of the resource"),
          )
      }
      let slice = @blockwise.slice_for_block2(body, effective)
      out = out.add_option(slice.block().to_option(@wire.OPT_BLOCK2))
      payload = slice.payload()
    }
    None =>
      if body_len > 1 << (self.preferred_szx + 4) {
        let slice = @blockwise.slice_for_block2(
          body,
          @blockwise.Block::new(0, false, self.preferred_szx),
        )
        out = out.add_option(slice.block().to_option(@wire.OPT_BLOCK2))
        payload = slice.payload()
      }
  }
  if request.has_option(@wire.OPT_SIZE2) || body_len > 1024 {
    out = out.add_option(@wire.CoapOption::uint(@wire.OPT_SIZE2, body_len))
  }
  out.with_payload(payload)
}

///|
/// Number of observers currently registered for a path.
pub fn Server::observer_count(self : Server, path : String) -> Int32 {
  self.registry.of_path(path).length().to_int()
}

///|
/// Build one notification per observer of `path`.  The caller supplies the new
/// representation because the payload lives in the resource handler, not in the
/// server.  Message ids are allocated by the caller's `next_mid` closure so that
/// the transport keeps control of the id space.
///
/// A representation larger than one block is sent as its first block only, with
/// `Block2: 0/m/SZX` alongside the Observe option (RFC 7959 section 3.4).  The
/// client fetches the rest with ordinary GETs, which is why every notification
/// carries an ETag: RFC 7959 section 2.4 requires the reassembling client to
/// check that all the blocks belong to the same representation, and without a
/// tag it can only hope they do.
pub fn Server::notifications(
  self : Server,
  path : String,
  code : @wire.Code,
  body : Bytes,
  now : Int32,
  next_mid : () -> Int32,
) -> Array[@wire.Message] {
  let subs = self.registry.touch(path, now)
  // A notification carries a representation, so it advertises the format the
  // resource declared; without it a client cannot tell what the bytes mean.
  let format = match self.resource(path) {
    Some(res) => res.content_format()
    None => -1
  }
  let body_len = body.length().to_int()
  let szx = self.preferred_szx
  let mut payload = body
  let mut block : @blockwise.Block? = None
  if body_len > 1 << (szx + 4) {
    let slice = @blockwise.slice_for_block2(
      body,
      @blockwise.Block::new(0, false, szx),
    )
    payload = slice.payload()
    block = Some(slice.block())
  }
  let out : Array[@wire.Message] = []
  for sub in subs {
    let mut note = @observe.notification(
      sub,
      @wire.Non,
      code,
      next_mid(),
      payload,
    )
    if format >= 0 {
      note = note.add_option(
        @wire.CoapOption::uint(@wire.OPT_CONTENT_FORMAT, format),
      )
    }
    note = note.add_option(@wire.CoapOption::new(@wire.OPT_ETAG, etag_of(body)))
    match block {
      Some(value) => note = note.add_option(value.to_option(@wire.OPT_BLOCK2))
      None => ()
    }
    if body_len > 1024 {
      note = note.add_option(@wire.CoapOption::uint(@wire.OPT_SIZE2, body_len))
    }
    out.push(note)
  }
  out
}
