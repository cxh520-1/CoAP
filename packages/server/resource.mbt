///|
/// A request as seen by a resource handler.  It carries the decoded message
/// plus the two pieces of context that handlers always need: the request path
/// and the identity of the peer (used for subscriptions and upload state).
pub struct Request {
  message : @wire.Message
  path : String
  remote : String
}

///|
/// Wraps a decoded message with the path it targeted and the peer it came from.
pub fn Request::new(
  message : @wire.Message,
  path : String,
  remote : String,
) -> Request {
  { message, path, remote, }
}

///|
/// The decoded message, for anything the accessors below do not cover.
pub fn Request::message(self : Request) -> @wire.Message {
  self.message
}

///|
/// The request method, e.g. `Code::get()`.
pub fn Request::code(self : Request) -> @wire.Code {
  self.message.code()
}

///|
/// The request path, e.g. `/sensors/temp`.
pub fn Request::path(self : Request) -> String {
  self.path
}

///|
/// The peer identifier as the transport reported it, e.g. `192.0.2.10:5683`.  Subscriptions and upload state key on it.
pub fn Request::remote(self : Request) -> String {
  self.remote
}

///|
/// The request body, empty when there is none.
pub fn Request::payload(self : Request) -> Bytes {
  self.message.payload()
}

///|
/// The request body, empty when there is none.
pub fn Request::payload_text(self : Request) -> String {
  @utf8.decode_lossy(self.message.payload()[:])
}

///|
/// Raw query string, e.g. `unit=celsius&fresh=1`.
pub fn Request::query(self : Request) -> String {
  self.message.uri_query()
}

///|
/// One query parameter, or `None` when it is absent.
pub fn Request::query_param(self : Request, name : String) -> String? {
  for part in self.message.uri_query().split("&") {
    let text = part.to_owned()
    match text.split("=").collect() {
      [key, value] =>
        if key.to_owned() == name {
          return Some(value.to_owned())
        }
      [key] => if key.to_owned() == name { return Some("") }
      _ => ()
    }
  }
  None
}

///|
/// A response produced by a handler.  Handlers build one and the server turns
/// it into a message, adding the token, message id, block options and Observe
/// sequence as needed.
pub struct Response {
  code : @wire.Code
  options : Array[@wire.CoapOption]
  payload : Bytes
}

///|
/// An empty response with the given code, no options and no payload.
pub fn Response::new(code : @wire.Code) -> Response {
  { code, options: [], payload: Bytes::from_array([]), }
}

///|
/// `2.05 Content` with a text/plain body.
pub fn Response::text(text : String) -> Response {
  Response::new(@wire.Code::content())
  .with_payload(@utf8.encode(text))
  .with_option(
    @wire.CoapOption::uint(@wire.OPT_CONTENT_FORMAT, @wire.CT_TEXT_PLAIN),
  )
}

///|
/// `2.05 Content` with an explicit content format.
pub fn Response::content(content_format : Int32, payload : Bytes) -> Response {
  Response::new(@wire.Code::content())
  .with_payload(payload)
  .with_option(@wire.CoapOption::uint(@wire.OPT_CONTENT_FORMAT, content_format))
}

///|
/// An error response with a short diagnostic body, which is what makes the
/// demo transcript readable without a Wireshark capture.
pub fn Response::error(code : @wire.Code, detail : String) -> Response {
  Response::new(code)
  .with_payload(@utf8.encode(detail))
  .with_option(
    @wire.CoapOption::uint(@wire.OPT_CONTENT_FORMAT, @wire.CT_TEXT_PLAIN),
  )
}

///|
/// The response code.
pub fn Response::code(self : Response) -> @wire.Code {
  self.code
}

///|
/// The response body.
pub fn Response::payload(self : Response) -> Bytes {
  self.payload
}

///|
/// Options added by the handler; the server appends the ones it needs for blockwise and Observe.
pub fn Response::options(self : Response) -> Array[@wire.CoapOption] {
  self.options
}

///|
/// A copy carrying `payload`.
pub fn Response::with_payload(self : Response, payload : Bytes) -> Response {
  { code: self.code, options: self.options, payload, }
}

///|
/// A copy with one option appended.
pub fn Response::with_option(
  self : Response,
  opt : @wire.CoapOption,
) -> Response {
  let options = self.options.copy()
  options.push(opt)
  { code: self.code, options, payload: self.payload, }
}

///|
/// A copy with a different code.
pub fn Response::with_code(self : Response, code : @wire.Code) -> Response {
  { code, options: self.options, payload: self.payload, }
}

///|
/// A resource in the server tree: one path, one handler, plus the metadata
/// that RFC 6690 discovery needs.
pub struct Resource {
  path : String
  title : String
  resource_type : String
  interfaces : String
  observable : Bool
  content_format : Int32
  /// Bit mask of the methods this resource implements.  A method that is not
  /// set is answered 4.05 instead of being passed to the handler.
  allowed : Int32
  handler : (Request) -> Response
}

///|
/// Mask bit for GET, the method every resource starts with.
pub const METHOD_GET : Int32 = 1

///|
/// Mask bit for PUT.
pub const METHOD_PUT : Int32 = 2

///|
/// Mask bit for POST.
pub const METHOD_POST : Int32 = 4

///|
/// Mask bit for DELETE.
pub const METHOD_DELETE : Int32 = 8

///|
/// A resource at `path` served by `handler`.  It starts with GET only, no discovery attributes, not observable, and no declared Content-Format.
pub fn Resource::new(
  path : String,
  handler : (Request) -> Response,
) -> Resource {
  {
    path,
    title: "",
    resource_type: "",
    interfaces: "",
    observable: false,
    // -1 means "not declared", which keeps the `ct` attribute off the link.
    content_format: -1,
    // GET is the only method a resource supports unless it says otherwise.
    allowed: METHOD_GET,
    handler,
  }
}

///|
/// A copy with a `title` attribute for discovery.
pub fn Resource::with_title(self : Resource, title : String) -> Resource {
  {
    path: self.path,
    title,
    resource_type: self.resource_type,
    interfaces: self.interfaces,
    observable: self.observable,
    content_format: self.content_format,
    allowed: self.allowed,
    handler: self.handler,
  }
}

///|
/// A copy with an `rt` (resource type) attribute for discovery.
pub fn Resource::with_type(self : Resource, resource_type : String) -> Resource {
  {
    path: self.path,
    title: self.title,
    resource_type,
    interfaces: self.interfaces,
    observable: self.observable,
    content_format: self.content_format,
    allowed: self.allowed,
    handler: self.handler,
  }
}

///|
/// A copy with an `if` (interface description) attribute for discovery.
pub fn Resource::with_interface(
  self : Resource,
  interfaces : String,
) -> Resource {
  {
    path: self.path,
    title: self.title,
    resource_type: self.resource_type,
    interfaces,
    observable: self.observable,
    content_format: self.content_format,
    allowed: self.allowed,
    handler: self.handler,
  }
}

///|
/// A copy marked observable, which shows up as `;obs` in discovery and lets clients subscribe.
pub fn Resource::with_observable(
  self : Resource,
  observable : Bool,
) -> Resource {
  {
    path: self.path,
    title: self.title,
    resource_type: self.resource_type,
    interfaces: self.interfaces,
    observable,
    content_format: self.content_format,
    allowed: self.allowed,
    handler: self.handler,
  }
}

///|
/// Declare the Content-Format this resource serves, so that discovery can
/// advertise it as `;ct=` (RFC 6690 section 3.1) and filter on it.
pub fn Resource::with_content_format(
  self : Resource,
  content_format : Int32,
) -> Resource {
  {
    path: self.path,
    title: self.title,
    resource_type: self.resource_type,
    interfaces: self.interfaces,
    observable: self.observable,
    content_format,
    allowed: self.allowed,
    handler: self.handler,
  }
}

///|
/// Replace the set of methods the resource implements.  Build the mask from
/// `METHOD_GET`, `METHOD_PUT`, `METHOD_POST` and `METHOD_DELETE` with `|`.
pub fn Resource::with_methods(self : Resource, allowed : Int32) -> Resource {
  {
    path: self.path,
    title: self.title,
    resource_type: self.resource_type,
    interfaces: self.interfaces,
    observable: self.observable,
    content_format: self.content_format,
    allowed,
    handler: self.handler,
  }
}

///|
/// The method mask, as set by `with_methods`.
pub fn Resource::allowed_methods(self : Resource) -> Int32 {
  self.allowed
}

///|
/// Bit of the mask that corresponds to a request code, or 0 for a code that is
/// not a request method.
fn method_bit(bits : Int32) -> Int32 {
  if bits == @wire.Code::get().bits() {
    return METHOD_GET
  }
  if bits == @wire.Code::put().bits() {
    return METHOD_PUT
  }
  if bits == @wire.Code::post().bits() {
    return METHOD_POST
  }
  if bits == @wire.Code::delete().bits() {
    return METHOD_DELETE
  }
  0
}

///|
/// True when `code_bits` names a method this resource implements.  A method that is not set is answered `4.05` and the handler does not run.
pub fn Resource::allows(self : Resource, code_bits : Int32) -> Bool {
  let bit = method_bit(code_bits)
  bit != 0 && (self.allowed & bit) != 0
}

///|
/// The resource path.
pub fn Resource::path(self : Resource) -> String {
  self.path
}

///|
/// The `title` attribute, or the empty string.
pub fn Resource::title(self : Resource) -> String {
  self.title
}

///|
/// The `rt` attribute, or the empty string.
pub fn Resource::resource_type(self : Resource) -> String {
  self.resource_type
}

///|
/// The `if` attribute, or the empty string.
pub fn Resource::interfaces(self : Resource) -> String {
  self.interfaces
}

///|
/// Whether clients may subscribe to this resource.
pub fn Resource::observable(self : Resource) -> Bool {
  self.observable
}

///|
/// The declared Content-Format, or -1 when the resource declared none.
pub fn Resource::content_format(self : Resource) -> Int32 {
  self.content_format
}

///|
/// The declared Content-Format as text, or the empty string when the resource
/// did not declare one.  Discovery filters compare against this form.
pub fn Resource::content_format_text(self : Resource) -> String {
  if self.content_format < 0 {
    ""
  } else {
    self.content_format.to_string()
  }
}

///|
/// Runs the handler.  The server calls this only after checking the method mask.
pub fn Resource::handle(self : Resource, request : Request) -> Response {
  (self.handler)(request)
}

///|
/// One CoRE Link Format entry, e.g. `</sensors/temp>;rt="temperature";obs`.
pub fn Resource::to_link(self : Resource) -> String {
  let buf = @buffer.Buffer(capacity=64)
  buf.write_utf8("<\{self.path}>")
  if self.resource_type.length() > 0 {
    buf.write_utf8(";rt=\"\{self.resource_type}\"")
  }
  if self.interfaces.length() > 0 {
    buf.write_utf8(";if=\"\{self.interfaces}\"")
  }
  if self.content_format >= 0 {
    buf.write_utf8(";ct=\{self.content_format}")
  }
  if self.title.length() > 0 {
    buf.write_utf8(";title=\"\{self.title}\"")
  }
  if self.observable {
    buf.write_utf8(";obs")
  }
  @utf8.decode_lossy(buf.to_bytes()[:])
}
