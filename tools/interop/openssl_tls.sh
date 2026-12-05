#!/usr/bin/env bash
# CoAP's TLS profile (TLS 1.2, TLS_PSK_WITH_AES_128_CCM_8) against OpenSSL.
#
# OpenSSL is the judge here, not us: it parses our ClientHello, our
# ServerHello, our key schedule and our records, and it produces the bytes we
# decode.  A unit test can only prove that two copies of this package agree.
#
# Direction A uses `s_server -rev`, which reverses a line and writes it back:
# the reversal that comes out of our client proves that OpenSSL decrypted
# exactly the bytes we sent, and that we decrypted its answer.  Because it works
# on a line, the client sends a trailing newline, and the reversal comes back
# with the newline first -- which is why the assertion below looks for the
# reversed text rather than for the whole quoted string.
#
# Usage: bash tools/interop/openssl_tls.sh   (run from the repository root)
set -euo pipefail

PSK="moonbit-interop-psk"
IDENTITY="moonbit"
CIPHER="PSK-AES128-CCM8"
# An eight byte AEAD tag counts as 64 bits of strength, which OpenSSL's default
# security level (2) refuses; the suite itself is the one RFC 7252 section 9.1.3
# names for provisioning, so both sides are asked for level 0 here.
CIPHERS="$CIPHER:@SECLEVEL=0"
CLIENT_TEXT="hello from moonbit client"
REVERSED=$(printf %s "$CLIENT_TEXT" | rev)
PSK_HEX=$(printf %s "$PSK" | od -An -tx1 | tr -d ' \n')
OUT="${TMPDIR:-/tmp}/moonbit-openssl-tls"
mkdir -p "$OUT"

echo "== CoAP's TLS profile against $(openssl version) =="
echo "   suite $CIPHERS, psk '$PSK' ($PSK_HEX), identity '$IDENTITY'"
echo

echo "-- Direction A: MoonBit client, OpenSSL server (s_server -rev)"
timeout 40 openssl s_server -accept 56851 -tls1_2 -nocert \
  -psk "$PSK_HEX" -cipher "$CIPHERS" -rev >"$OUT/s_server.txt" 2>&1 &
PEER=$!
sleep 2
moon run --target native cmd/secure-interop -- \
  tls-client 127.0.0.1:56851 "$PSK" "$IDENTITY" | tee "$OUT/client.txt" || true
kill "$PEER" 2>/dev/null || true
wait "$PEER" 2>/dev/null || true
grep -E "Protocol version|Ciphersuite" "$OUT/s_server.txt" | head -2 || true
if ! grep -q "$REVERSED" "$OUT/client.txt"; then
  echo "FAIL: OpenSSL's reversal of '$CLIENT_TEXT' did not come back" >&2
  cat "$OUT/s_server.txt" >&2 || true
  exit 1
fi

echo
echo "-- Direction B: OpenSSL client (s_client), MoonBit server"
moon run --target native cmd/secure-interop -- \
  tls-server 127.0.0.1:56852 "$PSK" "$IDENTITY" >"$OUT/server.txt" 2>&1 &
SERVER=$!
sleep 2
( printf 'hello from openssl'; sleep 2 ) | \
  timeout 40 openssl s_client -connect 127.0.0.1:56852 -tls1_2 \
    -psk "$PSK_HEX" -psk_identity "$IDENTITY" -cipher "$CIPHERS" -quiet \
    >"$OUT/s_client.txt" 2>"$OUT/s_client.err" || true
wait "$SERVER" 2>/dev/null || true
cat "$OUT/server.txt"
echo "s_client received: '$(cat "$OUT/s_client.txt")'"
if ! grep -q "tls-server: received 'hello from openssl'" "$OUT/server.txt"; then
  echo "FAIL: OpenSSL's application data did not reach the MoonBit server" >&2
  cat "$OUT/s_client.err" >&2 || true
  exit 1
fi
if ! grep -q "hello from moonbit server" "$OUT/s_client.txt"; then
  echo "FAIL: the MoonBit server's answer did not reach OpenSSL" >&2
  cat "$OUT/s_client.err" >&2 || true
  exit 1
fi

echo
echo "Both directions completed: TLS 1.2 with $CIPHER, PSK identity '$IDENTITY'."
