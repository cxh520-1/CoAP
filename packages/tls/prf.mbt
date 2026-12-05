///|
/// TLS 1.2 key derivation (RFC 5246 sections 5 and 8.1), with HMAC-SHA-256 as
/// the PRF hash.
///
/// Everything secret in a TLS 1.2 connection comes out of `p_hash`: the master
/// secret from the premaster secret, the traffic keys from the master secret,
/// and the Finished check value from the transcript.  The label is prepended to
/// the seed rather than mixed in, so a wrong label yields keys that still look
/// like random bytes -- the vectors in `tls_wbtest.mbt` are the only cheap way
/// to notice.

///|
/// `P_hash(secret, seed)` truncated to `length` bytes:
///
/// ```text
/// A(1)   = HMAC(secret, seed)
/// A(i)   = HMAC(secret, A(i-1))
/// output = HMAC(secret, A(1) || seed) || HMAC(secret, A(2) || seed) || ...
/// ```
pub fn p_hash(secret : Bytes, seed : Bytes, length : Int32) -> Bytes {
  let mut out = b""
  let mut a = seed
  while out.length() < length {
    a = @crypto.hmac_sha256(secret, a)
    out = @crypto.cat(out, @crypto.hmac_sha256(secret, @crypto.cat(a, seed)))
  }
  @crypto.cut(out, 0, length)
}

///|
/// `PRF(secret, label, seed)`: the labelled expansion every TLS 1.2 key
/// derivation is written in terms of.
pub fn prf(
  secret : Bytes,
  label : String,
  seed : Bytes,
  length : Int32,
) -> Bytes {
  p_hash(secret, @crypto.cat(@utf8.encode(label), seed), length)
}

///|
/// The premaster secret of a PSK handshake (RFC 4279 section 2): the PSK with a
/// zero string of the same length in front, each length-prefixed.
///
/// The zeros stand in for the Diffie-Hellman share that a plain PSK handshake
/// does not exchange.  Getting this order backwards is undetectable until the
/// Finished check fails, because both sides still derive plausible keys.
pub fn premaster_secret(psk : Bytes) -> Bytes {
  let n = psk.length()
  concat([be16(n), @crypto.repeat(b'\x00', n), be16(n), psk])
}

///|
/// The master secret from a premaster secret and the two hello randoms: 48
/// bytes under the label `master secret`.
pub fn master_secret(
  premaster : Bytes,
  client_random : Bytes,
  server_random : Bytes,
) -> Bytes {
  prf(premaster, "master secret", @crypto.cat(client_random, server_random), 48)
}

///|
/// The extended master secret (RFC 7627): the same 48 bytes, but bound to the
/// handshake transcript hash instead of the hello randoms.  A peer that offers
/// the extension gets this derivation; one that does not gets the legacy one.
pub fn extended_master_secret(premaster : Bytes, session_hash : Bytes) -> Bytes {
  prf(premaster, "extended master secret", session_hash, 48)
}

///|
/// The traffic key block.  For the one suite in this package it is
/// `client_key || server_key || client_iv || server_iv`, 40 bytes in total,
/// with the server random first in the seed (RFC 5246 section 6.3).
pub fn key_block(
  master : Bytes,
  client_random : Bytes,
  server_random : Bytes,
) -> Bytes {
  prf(
    master,
    "key expansion",
    @crypto.cat(server_random, client_random),
    KEY_BLOCK_LEN,
  )
}

///|
/// The Finished check value: 12 bytes of the PRF keyed by the master secret and
/// seeded with the transcript hash.
fn verify_data(
  master : Bytes,
  label : String,
  transcript_hash : Bytes,
) -> Bytes {
  prf(master, label, transcript_hash, 12)
}
