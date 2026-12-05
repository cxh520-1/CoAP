#!/usr/bin/env python3
"""A minimal aiocoap client for the CoAP-over-TCP interoperability test.

The MoonBit server must answer a client it did not write.  This script sends one
GET and one POST and prints what came back, so the CI log contains the peer's
verdict rather than our own assertion about ourselves.

Usage:
    python aiocoap_client.py coap+tcp://127.0.0.1:56832/hello
"""

import asyncio
import sys

import aiocoap


async def main(uri: str):
    context = await aiocoap.Context.create_client_context()
    try:
        get = aiocoap.Message(code=aiocoap.GET, uri=uri)
        response = await asyncio.wait_for(context.request(get).response, timeout=10)
        print(f"aiocoap: GET -> {response.code} {response.payload!r}", flush=True)

        post = aiocoap.Message(code=aiocoap.POST, uri=uri, payload=b"ping from aiocoap")
        posted = await asyncio.wait_for(context.request(post).response, timeout=10)
        print(f"aiocoap: POST -> {posted.code} {posted.payload!r}", flush=True)
    finally:
        await context.shutdown()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: aiocoap_client.py coap+tcp://host:port/path", file=sys.stderr)
        sys.exit(2)
    asyncio.run(main(sys.argv[1]))
