///|
/// Reassembles a response that arrives as a series of Block2 fragments.
///
/// RFC 7959 section 2.4 requires the client to glue the blocks together by
/// their own offsets and to refuse a transfer whose ETag changes halfway: a
/// proxy or a live resource may answer block 3 from a newer representation than
/// block 1, and a client that only concatenates payloads silently produces a
/// body that never existed on the server.
pub struct Block2Collector {
  body : Array[Byte]
  mut szx : Int32
  mut etag : Bytes
}

///|
/// An empty collector: no blocks yet, no ETag pinned.
pub fn Block2Collector::new() -> Block2Collector {
  { body: [], szx: 0, etag: Bytes::from_array([]), }
}

///|
/// Size class of the block that arrived last, which is the one the next block
/// number is computed against.
pub fn Block2Collector::szx(self : Block2Collector) -> Int32 {
  self.szx
}

///|
/// Bytes reassembled so far.
pub fn Block2Collector::received(self : Block2Collector) -> Int32 {
  self.body.length().to_int()
}

///|
/// The block number the peer should send next.
pub fn Block2Collector::expected_num(self : Block2Collector) -> Int32 {
  self.body.length().to_int() / (1 << (self.szx + 4))
}

///|
/// ETag of the representation being reassembled, or empty before the first
/// block pinned one.
pub fn Block2Collector::etag(self : Block2Collector) -> Bytes {
  self.etag
}

///|
/// Feed one response message.
///
/// A response without a Block2 option is a whole representation in one piece
/// and completes the transfer immediately.  Otherwise the block's own offset is
/// compared with the bytes already held, so a reordered or duplicated block is
/// rejected instead of being appended twice.
pub fn Block2Collector::push(
  self : Block2Collector,
  reply : @wire.Message,
) -> Result[Block1Status, BlockError] {
  let payload = reply.payload()
  let payload_len = payload.length().to_int()
  let block = match Block::from_message(reply, @wire.OPT_BLOCK2) {
    Ok(Some(block)) => block
    Ok(None) => return Ok(Complete(payload))
    Err(err) => return Err(err)
  }
  if payload_len > block.size() {
    return Err(PayloadTooLarge(payload_len, block.size()))
  }
  let received = self.body.length().to_int()
  if block.offset() != received {
    return Err(UnexpectedBlock(received / block.size(), block.num))
  }
  let tag = match reply.option(@wire.OPT_ETAG) {
    Some(opt) => opt.value()
    None => Bytes::from_array([])
  }
  if tag.length() > 0 {
    if self.etag.length() == 0 {
      self.etag = tag
    } else if !@wire.bytes_equal(self.etag, tag) {
      // RFC 7959 section 2.4: the representation changed between blocks, so
      // what is held is a mixture of two versions and must not be delivered.
      return Err(RepresentationChanged)
    }
  }
  self.szx = block.szx()
  for i in 0..<payload_len {
    self.body.push(payload[i])
  }
  if block.more() {
    Ok(AwaitingMore)
  } else {
    Ok(Complete(Bytes::from_array(self.body)))
  }
}
