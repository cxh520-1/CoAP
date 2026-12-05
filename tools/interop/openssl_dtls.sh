#!/usr/bin/env bash
# CoAP's DTLS profile (DTLS 1.2, TLS_PSK_WITH_AES_128_CCM_8) against OpenSSL.
#
# Over datagrams is where the parts a stream does not have live: the
# HelloVerifyRequest cookie exchange, the epoch and the explicit record sequence
# number, and flight retransmission.  OpenSSL implements all three independently
# of us, and here it is the client: `s_client -dtls1_2` walks the cookie
# exchange against our server and then sends a line of application data.
#
# Only one direction is possible in this script.  `s_server -dtls1_2` returns
# from its accept loop before any client connects (ACCEPT then DONE, zero
# handshakes, in OpenSSL 3.5), and it refuses `-rev` for DTLS in any case, so
# there is nothing for our client to talk to.  The other direction — our client
# against an OpenSSL-backed DTLS server — is libcoap's `coap-server` in
# `tools/interop/libcoap.sh`, direction D.
#
# Usage: bash tools/interop/openssl_dtls.sh   (run from the repository root)
set -euo pipefail

PSK="moonbit-interop-psk"
IDENTITY="moonbit"
CIPHER="PSK-AES128-CCM8"
# An eight byte AEAD tag counts as 64 bits of strength, which OpenSSL's default
# security level (2) refuses; see the TLS script for the same note.
CIPHERS="$CIPHER:@SECLEVEL=0"
PSK_HEX=$(printf %s "$PSK" | od -An -tx1 | tr -d ' \n')
OUT="${TMPDIR:-/tmp}/moonbit-openssl-dtls"
mkdir -p "$OUT"

echo "== CoAP's DTLS profile against $(openssl version) =="
echo "   suite $CIPHERS, psk '$PSK' ($PSK_HEX), identity '$IDENTITY'"
echo

echo "-- OpenSSL client (s_client -dtls1_2), MoonBit server"
moon run --target native cmd/secure-interop -- \
  dtls-server 127.0.0.1:56854 "$PSK" "$IDENTITY" >"$OUT/server.txt" 2>&1 &
SERVER=$!
sleep 2
( printf 'hello from openssl'; sleep 3 ) | \
  timeout 40 openssl s_client -dtls1_2 -connect 127.0.0.1:56854 \
    -psk "$PSK_HEX" -psk_identity "$IDENTITY" -cipher "$CIPHERS" -quiet \
    >"$OUT/s_client.txt" 2>"$OUT/s_client.err" || true
wait "$SERVER" 2>/dev/null || true
cat "$OUT/server.txt"
echo "s_client received: '$(cat "$OUT/s_client.txt")'"
if ! grep -q "dtls-server: received 'hello from openssl'" "$OUT/server.txt"; then
  echo "FAIL: OpenSSL's application data did not reach the MoonBit server over DTLS" >&2
  cat "$OUT/s_client.err" >&2 || true
  exit 1
fi
if ! grep -q "hello from moonbit server" "$OUT/s_client.txt"; then
  echo "FAIL: the MoonBit DTLS server's answer did not reach OpenSSL" >&2
  cat "$OUT/s_client.err" >&2 || true
  exit 1
fi

echo
echo "One direction completed end to end: DTLS 1.2 with $CIPHER, PSK identity '$IDENTITY'."
