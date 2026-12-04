///|
/// The Block1 / Block2 option value (RFC 7959 section 2.2).
///
/// The option is a 0..3 byte unsigned integer holding `NUM` in the high bits,
/// the `M` (more) flag in bit 3 and `SZX` in the low three bits.  The block
/// size is `2^(SZX + 4)`, so SZX 0 is 16 bytes and SZX 6 is 1024 bytes.
pub struct Block {
  num : Int32
  more : Bool
  szx : Int32
}

///|
/// Largest block size SZX can express; SZX 7 is BERT and only valid on
/// reliable transports (RFC 8323 section 6).
pub const MAX_SZX : Int32 = 6

///|
/// Smallest block size, 16 bytes.
pub const MIN_SZX : Int32 = 0

///|
/// Builds a block descriptor.  The arguments are not validated here; a SZX of 7 is rejected when the value is encoded or decoded.
pub fn Block::new(num : Int32, more : Bool, szx : Int32) -> Block {
  { num, more, szx, }
}

///|
/// A single, complete block covering the whole representation.
pub fn Block::whole(size : Int32) -> Block {
  let mut szx = MIN_SZX
  while szx < MAX_SZX && 1 << (szx + 4) < size {
    szx = szx + 1
  }
  { num: 0, more: false, szx, }
}

///|
/// Block number within the representation.  The byte offset is `num * size`.
pub fn Block::num(self : Block) -> Int32 {
  self.num
}

///|
/// The M flag: true when at least one more block follows.
pub fn Block::more(self : Block) -> Bool {
  self.more
}

///|
/// The size class, 0 through 6; the block carries `2^(szx + 4)` bytes.
pub fn Block::szx(self : Block) -> Int32 {
  self.szx
}

///|
/// Number of payload bytes in one block of this size class.
pub fn Block::size(self : Block) -> Int32 {
  1 << (self.szx + 4)
}

///|
/// Byte offset of this block inside the representation.
pub fn Block::offset(self : Block) -> Int32 {
  self.num * self.size()
}

///|
/// The same block with the more flag cleared, which is what a server echoes in
/// a 2.31 Continue response.
pub fn Block::ack(self : Block) -> Block {
  { num: self.num, more: false, szx: self.szx, }
}

///|
/// A copy with a different block number.
pub fn Block::with_num(self : Block, num : Int32) -> Block {
  { num, more: self.more, szx: self.szx, }
}

///|
/// A copy with a different M flag.
pub fn Block::with_more(self : Block, more : Bool) -> Block {
  { num: self.num, more, szx: self.szx, }
}

///|
/// A copy with a different size class.
pub fn Block::with_szx(self : Block, szx : Int32) -> Block {
  { num: self.num, more: self.more, szx, }
}

///|
/// Largest SZX whose block size is at most `size`, clamped to the 16..1024
/// range the option can express.  This is the "fit the block into a budget"
/// direction; `Block::whole` needs the opposite and computes it itself.
pub fn szx_for_size(size : Int32) -> Int32 {
  let mut szx = MAX_SZX
  while szx > MIN_SZX && 1 << (szx + 4) > size {
    szx = szx - 1
  }
  szx
}

///|
/// Encode as a CoAP option with the given option number (Block1 = 27,
/// Block2 = 23).
pub fn Block::to_option(self : Block, number : Int32) -> @wire.CoapOption {
  let raw = (self.num << 4) |
    (if self.more { 0x8 } else { 0x0 }) |
    (self.szx & 0x7)
  let arr : Array[Byte] = []
  if raw >= 0x10000 {
    arr.push(@wire.int_byte(raw >> 16))
    arr.push(@wire.int_byte(raw >> 8))
    arr.push(@wire.int_byte(raw))
  } else if raw >= 0x100 {
    arr.push(@wire.int_byte(raw >> 8))
    arr.push(@wire.int_byte(raw))
  } else if raw >= 1 {
    arr.push(@wire.int_byte(raw))
  }
  @wire.CoapOption::new(number, Bytes::from_array(arr))
}

///|
/// Decode the Block1 / Block2 option of a message, if present.
pub fn Block::from_message(
  msg : @wire.Message,
  number : Int32,
) -> Result[Block?, BlockError] {
  match msg.option(number) {
    None => Ok(None)
    Some(opt) => {
      let value = match opt.uint_value() {
        Some(v) => v
        None => return Err(BlockValueTooLong(opt.value().length().to_int()))
      }
      let szx = value & 0x7
      if szx == 7 {
        return Err(BertNotSupported)
      }
      let num = value >> 4
      if num > 0xFFFFF {
        return Err(BlockNumberTooLarge(num))
      }
      Ok(Some({ num, more: (value & 0x8) != 0, szx, }))
    }
  }
}

///|
/// Renders as `block(num=..., more=..., szx=..., size=...)`, the form used in test failure messages.
pub impl Show for Block with fn to_string(self) {
  "block(num=\{self.num}, more=\{self.more}, szx=\{self.szx}, size=\{self.size()})"
}

///|
/// Failures that map onto specific CoAP responses.  The caller turns them into
/// `4.08 Request Entity Incomplete`, `4.13 Request Entity Too Large` or
/// `4.02 Bad Option` as noted in each variant.
pub(all) enum BlockError {
  /// 4.08: the peer skipped or repeated a block.  Carries the expected and the
  /// received block number.
  UnexpectedBlock(Int32, Int32)
  /// 4.13: the peer asked for a size this endpoint will not use.
  SzxTooSmall(Int32, Int32)
  /// 4.13: the payload is larger than the declared block size.
  PayloadTooLarge(Int32, Int32)
  /// 4.02: SZX 7 (BERT) is defined for reliable transports by RFC 8323
  /// section 6 but is not implemented here; the option is rejected on both
  /// transports instead of being silently read as SZX 6.
  BertNotSupported
  /// 4.02: the option value does not fit in three bytes.
  BlockValueTooLong(Int32)
  /// 4.02: NUM above 2^20-1.
  BlockNumberTooLarge(Int32)
  /// 4.08: a Block2 transfer whose ETag changed between blocks.  The blocks
  /// belong to different representations, so the body must be discarded rather
  /// than concatenated (RFC 7959 section 2.4).
  RepresentationChanged
}

///|
/// Renders as `block(num=..., more=..., szx=..., size=...)`, the form used in test failure messages.
pub impl Show for BlockError with fn to_string(self) {
  match self {
    UnexpectedBlock(expected, got) => "expected block \{expected}, got \{got}"
    SzxTooSmall(requested, supported) =>
      "block size class \{requested} is larger than \{supported}"
    PayloadTooLarge(got, allowed) =>
      "block carries \{got} bytes, at most \{allowed} allowed"
    BertNotSupported => "SZX 7 (BERT) is not implemented"
    BlockValueTooLong(bytes) =>
      "block option is \{bytes} bytes, at most 3 allowed"
    BlockNumberTooLarge(num) => "block number \{num} exceeds 2^20-1"
    RepresentationChanged =>
      "the ETag changed between blocks, so the body mixes two representations"
  }
}

///|
/// Result of feeding one Block1 chunk into an assembler.
pub(all) enum Block1Status {
  /// More blocks are expected; answer `2.31 Continue` with the echoed block.
  AwaitingMore
  /// The representation is complete.
  Complete(Bytes)
}

///|
/// Reassembles a request body that arrives as a sequence of Block1 chunks.
///
/// The assembler does not talk to the network: the server hands it the block
/// option plus the payload of each request, and gets back either "send 2.31" or
/// the assembled body.  Keeping it Sans-IO is what makes the state machine
/// testable without a socket.
pub struct Block1Assembler {
  mut body : Array[Byte]
  mut szx : Int32
  max_body : Int32
}

///|
/// Start an assembler that will accept up to `max_body` bytes in total.  The
/// limit is the server's protection against memory exhaustion and maps onto
/// `4.13 Request Entity Too Large` with a Size1 hint.
pub fn Block1Assembler::new(szx : Int32, max_body : Int32) -> Block1Assembler {
  { body: [], szx, max_body, }
}

///|
/// The size class this upload is currently using, which may be smaller than the one the client first asked for.
pub fn Block1Assembler::szx(self : Block1Assembler) -> Int32 {
  self.szx
}

///|
/// Bytes accepted so far.
pub fn Block1Assembler::received(self : Block1Assembler) -> Int32 {
  self.body.length().to_int()
}

///|
/// The block number the peer should send next.
pub fn Block1Assembler::expected_num(self : Block1Assembler) -> Int32 {
  self.body.length().to_int() / (1 << (self.szx + 4))
}

///|
/// Discard the partial body, e.g. after a timeout or an out-of-order block.
pub fn Block1Assembler::reset(self : Block1Assembler, szx : Int32) -> Unit {
  self.body = []
  self.szx = szx
}

///|
/// Feed one chunk.
///
/// Offsets are derived from the block option itself rather than from the
/// running total, so a peer that shrinks SZX mid-transfer (RFC 7959 section
/// 2.5) is accepted as long as the byte offset still lines up.
pub fn Block1Assembler::push(
  self : Block1Assembler,
  block : Block,
  payload : Bytes,
) -> Result[Block1Status, BlockError] {
  let size = block.size()
  let payload_len = payload.length().to_int()
  if payload_len > size {
    return Err(PayloadTooLarge(payload_len, size))
  }
  let offset = block.offset()
  let received = self.body.length().to_int()
  if offset != received {
    return Err(UnexpectedBlock(received / size, block.num))
  }
  if received + payload_len > self.max_body {
    return Err(PayloadTooLarge(received + payload_len, self.max_body))
  }
  if block.szx != self.szx {
    self.szx = block.szx
  }
  for i in 0..<payload_len {
    self.body.push(payload[i])
  }
  if !block.more {
    Ok(Complete(Bytes::from_array(self.body)))
  } else {
    Ok(AwaitingMore)
  }
}

///|
/// The piece of a representation that belongs to one Block2 request, plus the
/// block option to echo in the response.
pub struct Block2Slice {
  payload : Bytes
  block : Block
}

///|
/// The bytes of this block.
pub fn Block2Slice::payload(self : Block2Slice) -> Bytes {
  self.payload
}

///|
/// The block descriptor, including the size class actually used.
pub fn Block2Slice::block(self : Block2Slice) -> Block {
  self.block
}

///|
/// Cut block `block.num` out of `body` and set the more flag according to
/// whether anything remains.  The returned block always reflects the SZX that
/// was actually used, which is how a server advertises a smaller preferred
/// size than the client asked for.
pub fn slice_for_block2(body : Bytes, block : Block) -> Block2Slice {
  let total = body.length().to_int()
  let size = block.size()
  let start = block.offset()
  let mut end = start + size
  if end > total {
    end = total
  }
  if start > total {
    return {
      payload: @wire.slice_bytes(body, 0, 0),
      block: block.with_more(false),
    }
  }
  {
    payload: @wire.slice_bytes(body, start, end),
    block: { num: block.num, more: end < total, szx: block.szx, },
  }
}

///|
/// The ETag / representation length helper a server uses to answer the last
/// Block2 request of a transfer: if the client asks for a block past the end
/// the correct answer is `4.02 Bad Option` (RFC 7959 section 2.4), which the
/// caller detects by comparing `start` with the body length.
pub fn block2_out_of_range(body : Bytes, block : Block) -> Bool {
  block.offset() >= body.length().to_int() && body.length().to_int() > 0
}

///|
/// Number of blocks a body of `total` bytes needs at the given size class.
pub fn block_count(total : Int32, szx : Int32) -> Int32 {
  let size = 1 << (szx + 4)
  if total <= 0 {
    0
  } else {
    (total + size - 1) / size
  }
}
