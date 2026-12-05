#!/usr/bin/env bash
# CoAP's DTLS profile (DTLS 1.2, TLS_PSK_WITH_AES_128_CCM_8) against OpenSSL.
#
# The same two directions as the TLS script, over datagrams, which is where the
# parts that streams do not have live: the HelloVerifyRequest cookie exchange,
# the epoch and the explicit record sequence number, and flight retransmission.
# OpenSSL implements all three independently of us.
#
# Usage: bash tools/interop/openssl_dtls.sh   (run from the repository root)
set -euo pipefail

PSK="moonbit-interop-psk"
IDENTITY="moonbit"
CIPHER="PSK-AES128-CCM8"
CLIENT_TEXT="hello from moonbit client"
REVERSED=$(printf %s "$CLIENT_TEXT" | rev)
PSK_HEX=$(printf %s "$PSK" | od -An -tx1 | tr -d ' \n')
OUT="${TMPDIR:-/tmp}/moonbit-openssl-dtls"
mkdir -p "$OUT"

echo "== CoAP's DTLS profile against $(openssl version) =="
echo "   suite $CIPHER, psk '$PSK' ($PSK_HEX), identity '$IDENTITY'"
echo

echo "-- Direction A: MoonBit client, OpenSSL server (s_server -rev -dtls1_2)"
timeout 30 openssl s_server -dtls1_2 -accept 56853 -nocert \
  -psk "$PSK_HEX" -cipher "$CIPHER" -rev -quiet \
  >"$OUT/s_server.txt" 2>&1 &
PEER=$!
sleep 2
moon run --target native cmd/secure-interop -- \
  dtls-client 127.0.0.1:56853 "$PSK" "$IDENTITY" | tee "$OUT/client.txt"
kill "$PEER" 2>/dev/null || true
wait "$PEER" 2>/dev/null || true
if ! grep -q "dtls-client: received '$REVERSED'" "$OUT/client.txt"; then
  echo "FAIL: OpenSSL's reversal of '$CLIENT_TEXT' did not come back over DTLS" >&2
  cat "$OUT/s_server.txt" >&2 || true
  exit 1
fi

echo
echo "-- Direction B: OpenSSL client (s_client -dtls1_2), MoonBit server"
moon run --target native cmd/secure-interop -- \
  dtls-server 127.0.0.1:56854 "$PSK" "$IDENTITY" >"$OUT/server.txt" 2>&1 &
SERVER=$!
sleep 2
( printf 'hello from openssl'; sleep 3 ) | \
  timeout 30 openssl s_client -dtls1_2 -connect 127.0.0.1:56854 \
    -psk "$PSK_HEX" -psk_identity "$IDENTITY" -cipher "$CIPHER" -quiet \
    >"$OUT/s_client.txt" 2>"$OUT/s_client.err"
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
echo "Both directions completed: DTLS 1.2 with $CIPHER, PSK identity '$IDENTITY'."
