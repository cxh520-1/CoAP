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
  /// How long an acknowledged exchange stays open waiting for the separate
  /// response (EXCHANGE_LIFETIME, 247 s).  RFC 7252 section 4.8.2 derives it
  /// from MAX_TRANSMIT_WAIT, MAX_LATENCY and PROCESSING_DELAY.
  exchange_lifetime : Int32
  /// Simultaneous outstanding confirmable interactions to one peer
  /// (NSTART, 1).  RFC 7252 section 4.7 makes this a hard limit, not advice.
  nstart : Int32
}

///|
/// The RFC 7252 section 4.8 defaults for IP networks: ACK_TIMEOUT 2 s, ACK_RANDOM_FACTOR 1.5, MAX_RETRANSMIT 4, EXCHANGE_LIFETIME 247 s, NSTART 1.
pub fn Parameters::default() -> Parameters {
  {
    ack_timeout: 2000,
    ack_random_factor_percent: 150,
    max_retransmit: 4,
    exchange_lifetime: 247000,
    nstart: 1,
  }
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
  /// Waiting for a free NSTART slot; the message has been built but not sent.
  mut deferred : Bool
  /// Last Observe sequence number accepted, or -1 before the first
  /// notification.  RFC 7641 section 3.4 needs it to drop reordered
  /// notifications.
  mut last_seq : Int32
  /// Arrival time of that notification, in seconds.
  mut last_time : Int32
  /// Message id of the most recent notification, or -1.  A Reset that cancels
  /// the observation has to quote it (RFC 7641 section 3.6).
  mut notify_mid : Int32
}

///|
/// The request as it was built; retransmissions resend exactly these bytes.
pub fn Exchange::message(self : Exchange) -> @wire.Message {
  self.message
}

///|
/// The token allocated for this exchange, which is how a response finds its way back.
pub fn Exchange::token(self : Exchange) -> Bytes {
  self.token
}

///|
/// How many times the message has been retransmitted so far.
pub fn Exchange::attempt(self : Exchange) -> Int32 {
  self.attempt
}

///|
/// The current retransmission interval in milliseconds; it doubles on every attempt.
pub fn Exchange::timeout(self : Exchange) -> Int32 {
  self.timeout
}

///|
/// When `tick` should retransmit next, on the same caller-supplied clock.
pub fn Exchange::deadline(self : Exchange) -> Int32 {
  self.deadline
}

///|
/// True once an empty ACK arrived.  Retransmission stops, but the exchange stays open for the separate response.
pub fn Exchange::is_acked(self : Exchange) -> Bool {
  self.acked
}

///|
/// True when the request asked to observe the target resource.
pub fn Exchange::is_observing(self : Exchange) -> Bool {
  self.observing
}

///|
/// True while waiting for a free NSTART slot: the message is built but has not been sent.
pub fn Exchange::is_deferred(self : Exchange) -> Bool {
  self.deferred
}

///|
/// Last Observe sequence number accepted, or -1 before the first notification.
pub fn Exchange::last_sequence(self : Exchange) -> Int32 {
  self.last_seq
}

///|
/// Message id of the most recent notification, or -1.  A Reset that cancels the observation has to quote it.
pub fn Exchange::notify_mid(self : Exchange) -> Int32 {
  self.notify_mid
}

///|
/// Arm the next retransmission: double the timeout and move the deadline.
pub fn Exchange::reschedule(self : Exchange, now : Int32) -> Unit {
  self.attempt = self.attempt + 1
  self.timeout = self.timeout * 2
  self.deadline = now + self.timeout
}

///|
/// Remember that the peer acknowledged this exchange; retransmission stops and
/// the exchange is kept for at most EXCHANGE_LIFETIME while it waits for the
/// separate response.  Without that deadline an acknowledged-but-silent peer
/// would keep the exchange (and the caller's pending counter) alive forever.
pub fn Exchange::mark_acked(
  self : Exchange,
  now : Int32,
  exchange_lifetime : Int32,
) -> Unit {
  self.acked = true
  self.deadline = now + exchange_lifetime
}

///|
/// Keep the exchange after the first response so later notifications with the
/// same token still match.
pub fn Exchange::mark_observing(self : Exchange) -> Unit {
  self.observing = true
}

///|
/// Hand the exchange its NSTART slot: it is sent now, with a fresh timer.
pub fn Exchange::release_slot(self : Exchange, now : Int32) -> Unit {
  self.deferred = false
  self.attempt = 0
  self.deadline = now + self.timeout
}

///|
/// Record the message id of a notification so a later Reset can quote it.
pub fn Exchange::note_notification(self : Exchange, message_id : Int32) -> Unit {
  self.notify_mid = message_id
}

///|
/// Apply the reordering rule of RFC 7641 section 3.4 to one notification.
///
/// Returns `true` when the notification is fresh and has been accepted as the
/// new reference point; `false` means it arrived out of order and must be
/// dropped without reaching the application.
pub fn Exchange::accept_sequence(
  self : Exchange,
  value : Int32,
  seconds : Int32,
) -> Bool {
  if self.last_seq < 0 {
    self.last_seq = value
    self.last_time = seconds
    return true
  }
  if @observe.is_newer(self.last_seq, self.last_time, value, seconds) {
    self.last_seq = value
    self.last_time = seconds
    return true
  }
  false
}

///|
/// What the client should do after a tick or after an incoming message.
pub(all) enum ClientAction {
  /// Send this message for the first time: it waited for an NSTART slot.
  Send(@wire.Message)
  /// Put this message on the wire again, unchanged.
  Retransmit(@wire.Message)
  /// The exchange exhausted its retransmissions or its exchange lifetime; the
  /// token identifies it.
  TimedOut(Bytes)
}

///|
/// What an incoming message means for the pending exchanges.
#derive(Eq, Debug)
pub(all) enum ClientEvent {
  /// A response whose token matches a pending request.
  Reply(@wire.Message)
  /// A notification older than the one already delivered, dropped per
  /// RFC 7641 section 3.4.
  Stale
  /// An empty ACK: the peer is working on a separate response.
  Acknowledged
  /// A reset, which cancels the exchange.
  Reset
  /// Nothing matched: a stray or duplicated message.
  Unmatched
}

///|
/// The client side of CoAP: message id and token allocation, NSTART slot
/// accounting, retransmission scheduling, and response matching.
///
/// It is Sans-IO in the same way as the server: `request` produces a message,
/// `tick` tells you when to send or resend it, `on_message` consumes what
/// arrived.  A transport only has to move bytes and call these three
/// functions.
pub struct Client {
  params : Parameters
  mut next_mid : Int32
  mut next_token : Int32
  mut exchanges : Array[Exchange]
}

///|
/// A client using the default transmission parameters.
pub fn Client::new() -> Client {
  { params: Parameters::default(), next_mid: 0, next_token: 0, exchanges: [], }
}

///|
/// A client with the given parameters, e.g. shortened timers so a test can reach `TimedOut` quickly.
pub fn Client::with_parameters(self : Client, params : Parameters) -> Client {
  {
    params,
    next_mid: self.next_mid,
    next_token: self.next_token,
    exchanges: self.exchanges,
  }
}

///|
/// The parameters currently in force.
pub fn Client::parameters(self : Client) -> Parameters {
  self.params
}

///|
/// Number of exchanges that are still waiting for a response, including the
/// ones queued for an NSTART slot.
pub fn Client::pending(self : Client) -> Int32 {
  self.exchanges.length().to_int()
}

///|
/// Confirmable exchanges that hold an NSTART slot right now.
pub fn Client::in_flight(self : Client) -> Int32 {
  self.count_in_flight()
}

///|
fn Client::count_in_flight(self : Client) -> Int32 {
  let mut n = 0
  for exchange in self.exchanges {
    if exchange.message().typ() == @wire.Con &&
      !exchange.is_acked() &&
      !exchange.is_deferred() {
      n = n + 1
    }
  }
  n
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
/// exchange.
///
/// A confirmable request only becomes sendable when an NSTART slot is free:
/// if one is already in flight, the exchange is queued and `tick` reports it
/// with `Send` once the slot is released (RFC 7252 section 4.7).  Non
/// confirmable requests are never queued.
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
  let timeout = initial_timeout(self.params, mid)
  let deferred = typ == @wire.Con &&
    self.count_in_flight() >= self.params.nstart
  self.exchanges.push({
    message,
    token,
    attempt: 0,
    timeout,
    // A Non-confirmable request is never retransmitted (RFC 7252 section
    // 4.3), so its only deadline is how long a response may take at all.
    deadline: if typ == @wire.Con {
      now + timeout
    } else {
      now + self.params.exchange_lifetime
    },
    acked: false,
    observing: false,
    deferred,
    last_seq: -1,
    last_time: 0,
    notify_mid: -1,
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
/// Stop an observation the cheap way: a Reset that quotes the message id of
/// the last notification, with the subscription forgotten immediately
/// (RFC 7641 section 3.6).  Returns `None` when the token is not observed.
pub fn Client::cancel_observe(self : Client, token : Bytes) -> @wire.Message? {
  for i in 0..<self.exchanges.length().to_int() {
    if self.exchanges[i].token() == token && self.exchanges[i].is_observing() {
      let mid = if self.exchanges[i].notify_mid() >= 0 {
        self.exchanges[i].notify_mid()
      } else {
        self.exchanges[i].message().message_id()
      }
      self.remove(i)
      // A Reset is an empty message: no token, no options, no payload.
      return Some(
        @wire.Message::new(@wire.Rst, @wire.Code::empty_message(), mid, b""),
      )
    }
  }
  None
}

///|
/// Explicit deregistration: a GET for the same path with the same token and
/// `Observe: 1` (RFC 7641 section 3.6).  Unlike `cancel_observe` this exchange
/// still produces a response, so the caller learns the final representation.
pub fn Client::deregister(
  self : Client,
  path : String,
  token : Bytes,
  now : Int32,
) -> @wire.Message {
  // Forget the observation first: the new exchange replaces it, and the
  // response to the deregistration retires itself as usual.
  let kept : Array[Exchange] = []
  for exchange in self.exchanges {
    if !(exchange.token() == token && exchange.is_observing()) {
      kept.push(exchange)
    }
  }
  self.exchanges = kept
  let mid = self.next_mid
  self.next_mid = (self.next_mid + 1) % 0x10000
  let message = @wire.Message::new(@wire.Con, @wire.Code::get(), mid, token)
    .set_uri_path(path)
    .add_option(@wire.CoapOption::uint(@wire.OPT_OBSERVE, 1))
  let timeout = initial_timeout(self.params, mid)
  let deferred = self.count_in_flight() >= self.params.nstart
  self.exchanges.push({
    message,
    token,
    attempt: 0,
    timeout,
    deadline: now + timeout,
    acked: false,
    observing: false,
    deferred,
    last_seq: -1,
    last_time: 0,
    notify_mid: -1,
  })
  message
}

///|
/// The empty ACK that acknowledges a confirmable response (RFC 7252 section
/// 5.2.2).  A separate response may be confirmable, and a client that never
/// acknowledges it makes the server retransmit until it gives up.
///
/// Returns `None` for ACK and NON messages, which need no acknowledgement.
///
/// Call it for every confirmable response, including one that `on_message`
/// reported as `Unmatched`: a retransmitted separate response whose ACK was
/// lost must still be acknowledged, or the server keeps resending it.
pub fn Client::acknowledge(msg : @wire.Message) -> @wire.Message? {
  if msg.typ() != @wire.Con {
    return None
  }
  // An empty message: no token, no options, no payload.
  Some(
    @wire.Message::new(
      @wire.Ack,
      @wire.Code::empty_message(),
      msg.message_id(),
      b"",
    ),
  )
}

///|
/// A GET for one specific Block2 fragment of `path`, carrying a fresh token.
///
/// RFC 7959 section 2.6 is explicit that the requests fetching the remaining
/// blocks of a notification "cannot make use of the token of the Observation
/// relationship", so this allocates its own token instead of reusing the
/// subscription's.  Pair it with `Block2Collector` to reassemble the body.
pub fn Client::block_request(
  self : Client,
  path : String,
  num : Int32,
  szx : Int32,
  now : Int32,
) -> @wire.Message {
  let base = self.request(@wire.Con, @wire.Code::get(), path, now)
  Client::with_block2(base, num, szx)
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
/// Drive the timers: queued requests get a slot, due exchanges are resent or
/// reported as timed out.
///
/// Two deadlines expire here.  A confirmable request that was never
/// acknowledged dies after MAX_RETRANSMIT retransmissions (MAX_TRANSMIT_WAIT,
/// 93 s).  A request that was acknowledged but never answered dies after
/// EXCHANGE_LIFETIME (247 s), which is the only feedback a caller gets when
/// the peer accepts the request and then goes silent.
pub fn Client::tick(self : Client, now : Int32) -> Array[ClientAction] {
  let actions : Array[ClientAction] = []
  let kept : Array[Exchange] = []
  for i in 0..<self.exchanges.length().to_int() {
    let exchange = self.exchanges[i]
    if exchange.is_deferred() {
      kept.push(exchange)
      continue
    }
    if exchange.deadline() > now {
      kept.push(exchange)
      continue
    }
    if exchange.is_acked() {
      if exchange.is_observing() {
        // An observation has no deadline: notifications may be hours apart.
        kept.push(exchange)
        continue
      }
      // Acknowledged, then silent for a whole EXCHANGE_LIFETIME.
      actions.push(TimedOut(exchange.token()))
      continue
    }
    if exchange.message().typ() != @wire.Con {
      // RFC 7252 section 4.3: a Non-confirmable message is never resent; a
      // missing response is reported once the exchange lifetime is over.
      actions.push(TimedOut(exchange.token()))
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
  // Queued requests are released after the expiry pass, so a slot freed by a
  // timeout is usable in the same tick.
  let released : Array[Exchange] = []
  let mut in_flight = self.count_in_flight()
  for exchange in self.exchanges {
    if exchange.is_deferred() && in_flight < self.params.nstart {
      exchange.release_slot(now)
      in_flight = in_flight + 1
      actions.push(Send(exchange.message()))
    }
    released.push(exchange)
  }
  self.exchanges = released
  actions
}

///|
/// Feed an incoming message at time `now`.  Matching is done on the token for
/// responses and on the message id for ACK/RST, exactly as RFC 7252 section
/// 5.3.2 prescribes.
pub fn Client::on_message(
  self : Client,
  msg : @wire.Message,
  now : Int32,
) -> ClientEvent {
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
        return self.match_response(msg, now)
      }
      match self.index_of_mid(msg.message_id()) {
        Some(i) => {
          self.exchanges[i].mark_acked(now, self.params.exchange_lifetime)
          Acknowledged
        }
        None => Unmatched
      }
    }
    @wire.Con | @wire.Non => self.match_response(msg, now)
  }
}

///|
/// Match a response on its token.  Non-observing exchanges are retired as soon
/// as the response arrives; observing ones stay registered and their
/// notifications are filtered for reordering.
fn Client::match_response(
  self : Client,
  msg : @wire.Message,
  now : Int32,
) -> ClientEvent {
  let token = msg.token()
  for i in 0..<self.exchanges.length().to_int() {
    if self.exchanges[i].token() == token {
      if self.exchanges[i].is_observing() {
        // A response proves the peer answered, so stop retransmitting, but
        // keep the exchange for later notifications.
        self.exchanges[i].mark_acked(now, self.params.exchange_lifetime)
        self.exchanges[i].note_notification(msg.message_id())
        match @observe.observe_value(msg) {
          Some(value) => {
            if self.exchanges[i].accept_sequence(value, now / 1000) {
              return Reply(msg)
            }
            return Stale
          }
          None => return Reply(msg)
        }
      } else {
        self.remove(i)
        return Reply(msg)
      }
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

///|
/// The earliest deadline among exchanges that still expect the clock to move,
/// on the same millisecond base the caller passes to `tick`.  `None` when
/// nothing is pending, which lets an event loop block on its socket instead of
/// polling at a fixed interval.
///
/// Deferred exchanges are skipped: they are waiting for a free NSTART slot, not
/// for time.  An acknowledged observation is skipped too: notifications may be
/// hours apart, and its stored deadline only marks when the exchange may be
/// forgotten, which `tick` already handles.
pub fn Client::next_deadline(self : Client) -> Int32? {
  let mut earliest : Int32? = None
  for exchange in self.exchanges {
    if exchange.is_deferred() {
      continue
    }
    if exchange.is_observing() && exchange.is_acked() {
      continue
    }
    let deadline = exchange.deadline()
    earliest = match earliest {
      None => Some(deadline)
      Some(current) => Some(if deadline < current { deadline } else { current })
    }
  }
  earliest
}
