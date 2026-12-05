#!/usr/bin/env bash
# CoAP against libcoap, the C reference implementation, over both transports.
#
# libcoap is the judge of everything above the socket: it builds the datagrams
# we decode, and it decodes the ones we build.  Over DTLS the record layer is
# judged at the same time, because libcoap's DTLS is OpenSSL's, not ours.
#
#   A  coap-client          -> our server, plain UDP
#   B  our client           -> coap-server, plain UDP
#   C  coap-client (DTLS)   -> our server, DTLS
#   D  our client           -> coap-server, DTLS
#
# libcoap's own resources are `/` (an index) and `/time`; our server answers
# `/hello`, which is why the paths differ between directions.
#
# One thing libcoap 4.3.4 cannot be told from the command line is which cipher
# suite to use: its `-c` is `certfile`, not a cipher, and a PSK run selects
# `PSK:!NULL` internally.  That list is fine for us — our suite is in it — but
# OpenSSL's default security level drops an eight byte AEAD tag, so the level is
# lowered through the configuration file the script exports as OPENSSL_CONF.
#
# Usage: bash tools/interop/libcoap.sh   (run from the repository root)
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
PSK="moonbit-interop-psk"
IDENTITY="moonbit"
OUT="${TMPDIR:-/tmp}/moonbit-libcoap"
mkdir -p "$OUT"
export OPENSSL_CONF="$HERE/openssl-seclevel0.cnf"

command -v coap-client >/dev/null || {
  echo "FAIL: coap-client is not installed" >&2
  exit 1
}
command -v coap-server >/dev/null || {
  echo "FAIL: coap-server is not installed" >&2
  exit 1
}

echo "== CoAP against libcoap =="
coap-client -h 2>&1 | head -2 || true
echo "   psk '$PSK', identity '$IDENTITY', OPENSSL_CONF=$OPENSSL_CONF"
echo

echo "-- Direction A: coap-client, MoonBit server (plain UDP)"
moon run --target native cmd/udp-interop -- server 127.0.0.1:56861 \
  >"$OUT/udp-server.txt" 2>&1 &
SERVER=$!
sleep 1
coap-client -m get coap://127.0.0.1:56861/hello >"$OUT/udp-client.txt" 2>&1 || true
wait "$SERVER" 2>/dev/null || true
cat "$OUT/udp-client.txt"
cat "$OUT/udp-server.txt"
grep -q "hello from moonbit" "$OUT/udp-client.txt" || {
  echo "FAIL: libcoap's client did not get our payload" >&2
  exit 1
}

echo
echo "-- Direction B: MoonBit client, coap-server (plain UDP)"
coap-server -A 127.0.0.1 -p 56862 >"$OUT/udp-peer.txt" 2>&1 &
PEER=$!
sleep 1
moon run --target native cmd/udp-interop -- client 127.0.0.1:56862 /time \
  >"$OUT/udp-ours.txt" 2>&1 || true
cat "$OUT/udp-ours.txt"
kill "$PEER" 2>/dev/null || true
wait "$PEER" 2>/dev/null || true
grep -q "GET -> 2.05" "$OUT/udp-ours.txt" || {
  echo "FAIL: our client did not get a 2.05 from coap-server" >&2
  cat "$OUT/udp-peer.txt" >&2 || true
  exit 1
}

echo
echo "-- Direction C: coap-client over DTLS, MoonBit server"
moon run --target native cmd/udp-interop -- dtls-server 127.0.0.1:56863 \
  >"$OUT/dtls-server.txt" 2>&1 &
SERVER=$!
sleep 1
coap-client -m get -u "$IDENTITY" -k "$PSK" \
  coaps://127.0.0.1:56863/hello >"$OUT/dtls-client.txt" 2>&1 || true
wait "$SERVER" 2>/dev/null || true
cat "$OUT/dtls-client.txt"
cat "$OUT/dtls-server.txt"
grep -q "hello from moonbit" "$OUT/dtls-client.txt" || {
  echo "FAIL: libcoap's DTLS client did not get our payload" >&2
  exit 1
}

echo
echo "-- Direction D: MoonBit client over DTLS, coap-server"
# `coap-server -p N` listens on N for UDP and on N+1 for DTLS: the first run of
# this direction sent a DTLS ClientHello to the plain port and libcoap answered
# with `discard malformed PDU`, which is exactly right for a server that was
# asked to read a CoAP datagram and got a handshake instead.
coap-server -A 127.0.0.1 -p 56864 -u "$IDENTITY" -k "$PSK" \
  >"$OUT/dtls-peer.txt" 2>&1 &
PEER=$!
sleep 1
moon run --target native cmd/udp-interop -- dtls-client 127.0.0.1:56865 /time "$PSK" \
  >"$OUT/dtls-ours.txt" 2>&1 || true
cat "$OUT/dtls-ours.txt"
kill "$PEER" 2>/dev/null || true
wait "$PEER" 2>/dev/null || true
grep -q "GET -> 2.05" "$OUT/dtls-ours.txt" || {
  echo "FAIL: our DTLS client did not get a 2.05 from coap-server" >&2
  cat "$OUT/dtls-peer.txt" >&2 || true
  exit 1
}

echo
echo "All four directions completed: CoAP over UDP and CoAP over DTLS, PSK identity '$IDENTITY'."
