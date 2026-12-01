///|
/// Transmission parameters from RFC 7252 section 4.8.  The defaults are the
/// ones the RFC prescribes for IP networks; they are values, not constants, so
/// experiments can shrink them without editing the library.
pub struct Parameters {
  /// Initial retransmission timeout in milliseconds (ACK_TIMEOUT, 2 s).
  ack_timeout : Int32
  /// Randomisation factor applied to the first timeout (ACK_RANDOM_FACTOR,
  /// 1.5).  It is expressed in percent to keep the arithmetic integral.
  ack_random_factor_percent : Int32
  /// Number of retransmissions of a confirmable message (MAX_RETRANSMIT, 4).
  max_retransmit : Int32
}

///|
pub fn Parameters::default() -> Parameters {
  { ack_timeout: 2000, ack_random_factor_percent: 150, max_retransmit: 4, }
}

///|
/// Worst case time a confirmable message is retransmitted for:
/// ACK_TIMEOUT * (2^MAX_RETRANSMIT - 1) * ACK_RANDOM_FACTOR = 45 s with the
/// defaults, as tabulated in RFC 7252 section 4.8.2.
pub fn Parameters::max_transmit_span(self : Parameters) -> Int32 {
  self.ack_timeout *
  ((1 << self.max_retransmit) - 1) *
  self.ack_random_factor_percent /
  100
}

///|
/// How long a client waits before giving up on a confirmable exchange:
/// ACK_TIMEOUT * (2^(MAX_RETRANSMIT+1) - 1) * ACK_RANDOM_FACTOR = 93 s with
/// the defaults.
pub fn Parameters::max_transmit_wait(self : Parameters) -> Int32 {
  self.ack_timeout *
  ((1 << (self.max_retransmit + 1)) - 1) *
  self.ack_random_factor_percent /
  100
}

///|
/// State of one confirmable exchange.  Retransmission is driven by an explicit
/// clock (`now` in milliseconds) instead of a timer so the state machine is
/// deterministic and can be unit tested.
pub struct Exchange {
  message : @wire.Message
  token : Bytes
  mut attempt : Int32
  mut timeout : Int32
  mut deadline : Int32
  mut acked : Bool
  mut observing : Bool
}

///|
pub fn Exchange::message(self : Exchange) -> @wire.Message {
  self.message
}

///|
pub fn Exchange::token(self : Exchange) -> Bytes {
  self.token
}

///|
pub fn Exchange::attempt(self : Exchange) -> Int32 {
  self.attempt
}

///|
pub fn Exchange::timeout(self : Exchange) -> Int32 {
  self.timeout
}

///|
pub fn Exchange::deadline(self : Exchange) -> Int32 {
  self.deadline
}

///|
pub fn Exchange::is_acked(self : Exchange) -> Bool {
  self.acked
}

///|
/// Arm the next retransmission: double the timeout and move the deadline.
pub fn Exchange::reschedule(self : Exchange, now : Int32) -> Unit {
  self.attempt = self.attempt + 1
  self.timeout = self.timeout * 2
  self.deadline = now + self.timeout
}

///|
/// Remember that the peer acknowledged this exchange; retransmission stops but
/// the exchange stays registered while it waits for the separate response.
pub fn Exchange::mark_acked(self : Exchange) -> Unit {
  self.acked = true
}

///|
/// Keep the exchange after the first response so later notifications with the
/// same token still match.
pub fn Exchange::mark_observing(self : Exchange) -> Unit {
  self.observing = true
}

///|
/// What the client should do after a tick or after an incoming message.
pub(all) enum ClientAction {
  /// Put this message on the wire again, unchanged.
  Retransmit(@wire.Message)
  /// The exchange exhausted its retransmissions; the token identifies it.
  TimedOut(Bytes)
}

///|
/// What an incoming message means for the pending exchanges.
#derive(Eq, Debug)
pub(all) enum ClientEvent {
  /// A response whose token matches a pending request.
  Reply(@wire.Message)
  /// An empty ACK: the peer is working on a separate response.
  Acknowledged
  /// A reset, which cancels the exchange.
  Reset
  /// Nothing matched: a stray or duplicated message.
  Unmatched
}

///|
/// The client side of CoAP: message id and token allocation, retransmission
/// scheduling, and response matching.
///
/// It is Sans-IO in the same way as the server: `request` produces a message,
/// `tick` produces retransmissions, `on_message` consumes what arrived.  A
/// transport only has to move bytes and call these three functions.
pub struct Client {
  params : Parameters
  mut next_mid : Int32
  mut next_token : Int32
  mut exchanges : Array[Exchange]
}

///|
pub fn Client::new() -> Client {
  { params: Parameters::default(), next_mid: 0, next_token: 0, exchanges: [], }
}

///|
pub fn Client::with_parameters(self : Client, params : Parameters) -> Client {
  {
    params,
    next_mid: self.next_mid,
    next_token: self.next_token,
    exchanges: self.exchanges,
  }
}

///|
pub fn Client::parameters(self : Client) -> Parameters {
  self.params
}

///|
/// Number of exchanges that are still waiting for a response.
pub fn Client::pending(self : Client) -> Int32 {
  self.exchanges.length().to_int()
}

///|
/// First retransmission timeout: ACK_TIMEOUT scaled by a factor between 1.0
/// and ACK_RANDOM_FACTOR.  The jitter is derived from the message id so that
/// runs are reproducible; a real deployment would seed it from the clock.
fn initial_timeout(params : Parameters, message_id : Int32) -> Int32 {
  let spread = params.ack_random_factor_percent - 100
  let step = message_id * 37 % (spread + 1)
  params.ack_timeout * (100 + step) / 100
}

///|
/// Build a request, allocate its message id and token, and register the
/// exchange.  The returned message is ready to send at time `now`.
pub fn Client::request(
  self : Client,
  typ : @wire.MsgType,
  code : @wire.Code,
  path : String,
  now : Int32,
) -> @wire.Message {
  let mid = self.next_mid
  self.next_mid = (self.next_mid + 1) % 0x10000
  let token = self.allocate_token()
  let message = @wire.Message::new(typ, code, mid, token).set_uri_path(path)
  self.exchanges.push({
    message,
    token,
    attempt: 0,
    timeout: initial_timeout(self.params, mid),
    deadline: now + initial_timeout(self.params, mid),
    acked: false,
    observing: false,
  })
  message
}

///|
/// A four byte token, the length RFC 7252 section 5.3.1 recommends against
/// anything shorter.
fn Client::allocate_token(self : Client) -> Bytes {
  let value = self.next_token
  self.next_token = (self.next_token + 1) % 0x40000000
  Bytes::from_array([
    @wire.int_byte(value >> 24),
    @wire.int_byte(value >> 16),
    @wire.int_byte(value >> 8),
    @wire.int_byte(value),
  ])
}

///|
/// Register an observe request: the exchange is kept after the first response
/// so notifications with the same token keep matching.
pub fn Client::observe(
  self : Client,
  path : String,
  now : Int32,
) -> @wire.Message {
  let base = self.request(@wire.Con, @wire.Code::get(), path, now)
  let message = base.add_option(@wire.CoapOption::uint(@wire.OPT_OBSERVE, 0))
  let token = base.token()
  for i in 0..<self.exchanges.length().to_int() {
    if self.exchanges[i].token() == token {
      self.exchanges[i].mark_observing()
    }
  }
  message
}

///|
/// Add a Block2 option to a request so it fetches one specific block.
pub fn Client::with_block2(
  request : @wire.Message,
  num : Int32,
  szx : Int32,
) -> @wire.Message {
  request.add_option(
    @blockwise.Block::new(num, false, szx).to_option(@wire.OPT_BLOCK2),
  )
}

///|
/// Drive the retransmission timers: every exchange whose deadline passed is
/// either resent or reported as timed out.
pub fn Client::tick(self : Client, now : Int32) -> Array[ClientAction] {
  let actions : Array[ClientAction] = []
  let kept : Array[Exchange] = []
  for i in 0..<self.exchanges.length().to_int() {
    let exchange = self.exchanges[i]
    if exchange.deadline() > now || exchange.is_acked() {
      kept.push(exchange)
      continue
    }
    if exchange.attempt() >= self.params.max_retransmit {
      actions.push(TimedOut(exchange.token()))
      continue
    }
    exchange.reschedule(now)
    actions.push(Retransmit(exchange.message()))
    kept.push(exchange)
  }
  self.exchanges = kept
  actions
}

///|
/// Feed an incoming message.  Matching is done on the token for responses and
/// on the message id for ACK/RST, exactly as RFC 7252 section 5.3.2 prescribes.
pub fn Client::on_message(self : Client, msg : @wire.Message) -> ClientEvent {
  match msg.typ() {
    @wire.Rst => {
      let index = self.index_of_mid(msg.message_id())
      match index {
        Some(i) => {
          self.remove(i)
          Reset
        }
        None => Unmatched
      }
    }
    @wire.Ack => {
      if !msg.code().is_empty() {
        return self.match_response(msg)
      }
      match self.index_of_mid(msg.message_id()) {
        Some(i) => {
          self.exchanges[i].mark_acked()
          Acknowledged
        }
        None => Unmatched
      }
    }
    @wire.Con | @wire.Non => self.match_response(msg)
  }
}

///|
/// Match a response on its token.  Non-observing exchanges are retired as soon
/// as the response arrives; observing ones stay registered.
fn Client::match_response(self : Client, msg : @wire.Message) -> ClientEvent {
  let token = msg.token()
  for i in 0..<self.exchanges.length().to_int() {
    if self.exchanges[i].token() == token {
      if self.exchanges[i].observing {
        // Keep observing, but a response proves the peer answered, so stop
        // retransmitting the request.
        self.exchanges[i].mark_acked()
      } else {
        self.remove(i)
      }
      return Reply(msg)
    }
  }
  Unmatched
}

///|
fn Client::index_of_mid(self : Client, message_id : Int32) -> Int32? {
  for i in 0..<self.exchanges.length().to_int() {
    if self.exchanges[i].message().message_id() == message_id {
      return Some(i)
    }
  }
  None
}

///|
fn Client::remove(self : Client, index : Int32) -> Unit {
  let kept : Array[Exchange] = []
  for i in 0..<self.exchanges.length().to_int() {
    if i != index {
      kept.push(self.exchanges[i])
    }
  }
  self.exchanges = kept
}
