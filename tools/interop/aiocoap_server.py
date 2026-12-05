#!/usr/bin/env python3
"""A minimal aiocoap server that speaks CoAP over TCP (RFC 8323).

It exists for one reason: to be the other implementation in the interoperability
test.  The MoonBit side of this repository must talk to something it did not
write, and aiocoap is the reference implementation with a TCP transport, so a
GET answered here — and a POST received here — is evidence that our frames are
not merely self-consistent.

Usage:
    python aiocoap_server.py <port> [path] [payload]

Prints one line per event so the CI log shows what the peer actually saw.
"""

import asyncio
import sys

import aiocoap
import aiocoap.resource as resource


class Hello(resource.Resource):
    """A read-only resource, plus a writable echo so the test can POST too."""

    def __init__(self, payload: bytes):
        super().__init__()
        self.payload = payload
        self.last_post = None

    async def render_get(self, request):
        print(f"aiocoap: GET {request.opt.uri_path}", flush=True)
        return aiocoap.Message(payload=self.payload)

    async def render_post(self, request):
        self.last_post = request.payload
        print(
            f"aiocoap: POST {request.opt.uri_path} {len(request.payload)} bytes",
            flush=True,
        )
        return aiocoap.Message(code=aiocoap.CHANGED, payload=request.payload)


async def main(port: int, path: str, payload: bytes):
    root = resource.Site()
    root.add_resource([path], Hello(payload))
    await aiocoap.Context.create_server_context(
        root,
        bind=("127.0.0.1", port),
        transports=["tcpserver"],
    )
    print(f"aiocoap: listening on coap+tcp://127.0.0.1:{port}", flush=True)
    # Serve until the process is killed.  A bare Future keeps the loop alive
    # without polling; the CI runner stops the process when the test is done.
    await asyncio.get_running_loop().create_future()


if __name__ == "__main__":
    argv = sys.argv[1:]
    port = int(argv[0]) if argv else 56830
    path = argv[1].lstrip("/") if len(argv) > 1 else "hello"
    payload = argv[2].encode() if len(argv) > 2 else b"hello from aiocoap"
    try:
        asyncio.run(main(port, path, payload))
    except KeyboardInterrupt:
        pass
