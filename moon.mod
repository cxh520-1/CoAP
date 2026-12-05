name = "cxh520-1/coap"

version = "0.1.0"

readme = "README.mbt.md"

repository = "https://github.com/cxh520-1/CoAP"

license = "Apache-2.0"

keywords = [
  "coap",
  "iot",
  "rfc7252",
  "blockwise",
  "observe",
  "oscore",
  "protocol",
]

preferred_target = "wasm"

description = "CoAP toolkit for MoonBit: RFC 7252 message and option codecs, resource server and client, block-wise transfer, observe, OSCORE, and a native UDP endpoint."

import {
  "moonbitlang/async@0.22.4",
}
