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
}

///|
pub fn Server::new() -> Server {
  {
    resources: [],
    registry: @observe.Registry::new(),
    // 64 KiB is the Size1 ceiling most constrained devices advertise.
    max_body: 65536,
    // 1024 byte blocks fit in a 1280 byte IPv6 MTU without fragmentation.
    preferred_szx: 6,
    uploads: [],
  }
}

///|
pub fn Server::with_max_body(self : Server, max_body : Int32) -> Server {
  {
    resources: self.resources,
    registry: self.registry,
    max_body,
    preferred_szx: self.preferred_szx,
    uploads: self.uploads,
  }
}

///|
pub fn Server::with_preferred_szx(self : Server, szx : Int32) -> Server {
  {
    resources: self.resources,
    registry: self.registry,
    max_body: self.max_body,
    preferred_szx: szx,
    uploads: self.uploads,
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
pub fn Server::resources(self : Server) -> Array[Resource] {
  self.resources
}

///|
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
/// Handle one decoded request and return the message to send back, or `None`
/// when nothing should be sent (a NON request whose response would be empty,
/// or a message that is not a request at all).
pub fn Server::handle(
  self : Server,
  remote : String,
  msg : @wire.Message,
) -> @wire.Message? {
  if !msg.code().is_request() {
    return None
  }
  let outcome = self.respond(remote, msg)
  match outcome {
    None => None
    Some(reply) => Some(self.build_reply(msg, reply))
  }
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
    return Some(
      Response::content(@wire.CT_LINK_FORMAT, @utf8.encode(self.link_format())),
    )
  }
  let resource = match self.resource(path) {
    Some(res) => res
    None =>
      return Some(
        Response::error(@wire.Code::not_found(), "no resource at \{path}"),
      )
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
          return Some(
            Response::error(code, "\{err}").with_option(
              hint.to_option(@wire.OPT_BLOCK1),
            ),
          )
        }
      }
    Err(err) => return Some(Response::error(@wire.Code::bad_option(), "\{err}"))
  }
  // Observe registration is only meaningful for GET on an observable resource.
  let action = @observe.request_action(msg)
  if msg.code().bits() == @wire.Code::get().bits() && resource.observable() {
    match action {
      @observe.Register => {
        let seq = self.registry.subscribe(path, remote, msg.token(), 0)
        let reply = resource.handle(request)
        return Some(
          reply.with_option(@wire.CoapOption::uint(@wire.OPT_OBSERVE, seq)),
        )
      }
      @observe.Deregister => {
        self.registry.unsubscribe(path, remote, msg.token()) |> ignore
        return Some(resource.handle(request))
      }
      @observe.NotObserved => ()
    }
  }
  Some(resource.handle(request))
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
fn Server::build_reply(
  self : Server,
  request : @wire.Message,
  reply : Response,
) -> @wire.Message {
  let typ = match request.typ() {
    @wire.Con => @wire.Ack
    _ => @wire.Non
  }
  let mut out = @wire.Message::new(
    typ,
    reply.code(),
    request.message_id(),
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
pub fn Server::notifications(
  self : Server,
  path : String,
  code : @wire.Code,
  body : Bytes,
  now : Int32,
  next_mid : () -> Int32,
) -> Array[@wire.Message] {
  let subs = self.registry.touch(path, now)
  let out : Array[@wire.Message] = []
  for sub in subs {
    let note = @observe.notification(sub, @wire.Non, code, next_mid(), body)
    out.push(note)
  }
  out
}
