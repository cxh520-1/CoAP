///|
/// A sliding replay window over Partial IVs.
///
/// OSCORE relies on the Partial IV being monotonically increasing per sender
/// key, so a receiver only has to remember the highest value seen and which of
/// the 32 values below it already arrived.  Anything older than the window is
/// rejected outright: accepting it would need unbounded state, and an attacker
/// could then keep a captured message alive forever.
///
/// The window is 32 bits because a single `Int` holds it without a loop, and
/// CoAP's reordering on a datagram transport is bounded by the exchange
/// lifetime, which is far below 32 messages.
pub struct ReplayWindow {
  mut highest : Int32
  mut bits : Int32
}

///|
/// An empty window.  `highest` starts at -1 so that Partial IV zero is accepted.
pub fn ReplayWindow::new() -> ReplayWindow {
  { highest: -1, bits: 0, }
}

///|
/// Record `seq` and report whether it is fresh.
///
/// Returns `false` for a value that already arrived and for one that fell out of
/// the window; both are replays as far as the receiver is concerned.
pub fn ReplayWindow::accept(self : ReplayWindow, seq : Int32) -> Bool {
  if seq < 0 {
    return false
  }
  if self.highest < 0 {
    self.highest = seq
    self.bits = 1
    return true
  }
  if seq > self.highest {
    let shift = seq - self.highest
    self.bits = if shift >= 32 { 1 } else { (self.bits << shift) | 1 }
    self.highest = seq
    return true
  }
  let offset = self.highest - seq
  if offset >= 32 {
    return false
  }
  let mask = 1 << offset
  if (self.bits & mask) != 0 {
    return false
  }
  self.bits = self.bits | mask
  true
}

///|
/// The highest Partial IV accepted so far, or -1 when the window is empty.
pub fn ReplayWindow::highest(self : ReplayWindow) -> Int32 {
  self.highest
}
