///|
/// What a request asks of the Observe option (RFC 7641 section 2).
#derive(Eq, Debug)
pub(all) enum ObserveAction {
  /// The request carries no Observe option: plain GET.
  NotObserved
  /// Observe value 0: add me to the list of observers.
  Register
  /// Observe value 1: remove me from the list of observers.
  Deregister
}

///|
/// Sequence numbers are 24 bit and wrap around, so comparison has to be done
/// modulo 2^24 rather than with `>`.
pub const SEQ_MODULUS : Int32 = 1 << 24

///|
/// If a notification arrives more than this many seconds after the previous
/// one, it is considered fresh regardless of its sequence number
/// (RFC 7641 section 3.4).  The value is 128 seconds.
pub const FRESHNESS_WINDOW : Int32 = 128

///|
/// Interpret the Observe option of a request.
pub fn request_action(msg : @wire.Message) -> ObserveAction {
  match msg.uint_option(@wire.OPT_OBSERVE) {
    None => NotObserved
    Some(0) => Register
    Some(1) => Deregister
    // Any other value is a protocol violation; treat it as "do not observe"
    // so that a confused client cannot create a subscription.
    Some(_) => NotObserved
  }
}

///|
/// The Observe option value of a notification, if the message carries one.
pub fn observe_value(msg : @wire.Message) -> Int32? {
  msg.uint_option(@wire.OPT_OBSERVE)
}

///|
/// True when the response to a registration is a notification (it carries an
/// Observe option), meaning the subscription is in place.
pub fn is_notification(msg : @wire.Message) -> Bool {
  msg.has_option(@wire.OPT_OBSERVE)
}

///|
/// Ordering test from RFC 7641 section 3.4.
///
/// `previous_value` / `next_value` are 24 bit sequence numbers and the two
/// timestamps are in seconds.  A notification is fresh when the clock alone
/// proves it (more than 128 seconds since the last one) or when the sequence
/// number advanced by less than half the modulus.
pub fn is_newer(
  previous_value : Int32,
  previous_time : Int32,
  next_value : Int32,
  next_time : Int32,
) -> Bool {
  if next_time > previous_time + FRESHNESS_WINDOW {
    return true
  }
  let v1 = previous_value % SEQ_MODULUS
  let v2 = next_value % SEQ_MODULUS
  if v1 < v2 && v2 - v1 < SEQ_MODULUS / 2 {
    return true
  }
  if v1 > v2 && v1 - v2 > SEQ_MODULUS / 2 {
    return true
  }
  false
}

///|
/// One registered observer: who to notify, about which resource, and with
/// which token the response must be matched.
pub struct Subscription {
  path : String
  remote : String
  token : Bytes
  mut seq : Int32
  mut last_sent : Int32
}

///|
/// The path the client subscribed to.
pub fn Subscription::path(self : Subscription) -> String {
  self.path
}

///|
/// The subscriber's peer identifier, as the transport reported it.
pub fn Subscription::remote(self : Subscription) -> String {
  self.remote
}

///|
/// The token the client subscribed with; every notification for this subscription must carry it.
pub fn Subscription::token(self : Subscription) -> Bytes {
  self.token
}

///|
/// The last Observe sequence number sent for this subscription, which the next notification increments.
pub fn Subscription::seq(self : Subscription) -> Int32 {
  self.seq
}

///|
/// Advance this subscription to the next sequence number and remember when it
/// was last sent.  Mutating through `self` is what makes the registry a live
/// structure rather than a list of values.
pub fn Subscription::bump(self : Subscription, now : Int32) -> Int32 {
  self.seq = (self.seq + 1) % SEQ_MODULUS
  self.last_sent = now
  self.seq
}

///|
/// The observer list of a server.  It is a plain array rather than a hash map
/// because a CoAP endpoint serves tens, not millions, of observers per
/// resource, and iteration order then stays deterministic for tests.
pub struct Registry {
  mut items : Array[Subscription]
}

///|
/// An empty registry.
pub fn Registry::new() -> Registry {
  { items: [], }
}

///|
/// How many subscriptions are currently registered.
pub fn Registry::len(self : Registry) -> Int32 {
  self.items.length().to_int()
}

///|
/// Register `remote` for `path`.  A repeated registration with the same token
/// replaces the previous one, which is what RFC 7641 section 4.1 requires when
/// a client re-registers after losing state.
pub fn Registry::subscribe(
  self : Registry,
  path : String,
  remote : String,
  token : Bytes,
  seq : Int32,
) -> Int32 {
  let kept : Array[Subscription] = []
  for item in self.items {
    let same = item.path == path && item.remote == remote && item.token == token
    if !same {
      kept.push(item)
    }
  }
  kept.push({ path, remote, token, seq, last_sent: 0, })
  self.items = kept
  seq
}

///|
/// Remove one observer.  Returns whether anything was removed.
pub fn Registry::unsubscribe(
  self : Registry,
  path : String,
  remote : String,
  token : Bytes,
) -> Bool {
  let kept : Array[Subscription] = []
  let mut removed = false
  for item in self.items {
    let same = item.path == path && item.remote == remote && item.token == token
    if same {
      removed = true
    } else {
      kept.push(item)
    }
  }
  self.items = kept
  removed
}

///|
/// Remove every subscription of one peer that uses `token`, regardless of the
/// resource.  RFC 7641 section 3.6 uses exactly this rule when a notification
/// is answered with a Reset: the token identifies the subscription, and the
/// server must forget it without knowing which path it belonged to.
pub fn Registry::unsubscribe_token(
  self : Registry,
  remote : String,
  token : Bytes,
) -> Int32 {
  let kept : Array[Subscription] = []
  let mut removed = 0
  for item in self.items {
    if item.remote == remote && item.token == token {
      removed = removed + 1
    } else {
      kept.push(item)
    }
  }
  self.items = kept
  removed
}

///|
/// Drop every observer of a resource, e.g. when the resource is deleted.
pub fn Registry::drop_path(self : Registry, path : String) -> Int32 {
  let kept : Array[Subscription] = []
  let mut dropped = 0
  for item in self.items {
    if item.path == path {
      dropped = dropped + 1
    } else {
      kept.push(item)
    }
  }
  self.items = kept
  dropped
}

///|
/// Observers of one resource, in registration order.
pub fn Registry::of_path(self : Registry, path : String) -> Array[Subscription] {
  let out : Array[Subscription] = []
  for item in self.items {
    if item.path == path {
      out.push(item)
    }
  }
  out
}

///|
/// Advance the sequence number of every observer of `path` and return the
/// pairs to notify.  The new value is `(previous + 1) mod 2^24`.
pub fn Registry::touch(
  self : Registry,
  path : String,
  now : Int32,
) -> Array[Subscription] {
  let out : Array[Subscription] = []
  for i in 0..<self.items.length().to_int() {
    let item = self.items[i]
    if item.path() == path {
      let _ = item.bump(now)
      out.push(item)
    }
  }
  out
}

///|
/// Build the notification for one subscription: same token as the original
/// request, Observe option carrying the sequence number, and the given code
/// and payload.
pub fn notification(
  sub : Subscription,
  typ : @wire.MsgType,
  code : @wire.Code,
  message_id : Int32,
  payload : Bytes,
) -> @wire.Message {
  @wire.Message::new(typ, code, message_id, sub.token)
  .add_option(@wire.CoapOption::uint(@wire.OPT_OBSERVE, sub.seq))
  .with_payload(payload)
}
