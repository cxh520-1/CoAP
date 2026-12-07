# Third-party notices

This repository is distributed under the Apache License, Version 2.0 (`LICENSE`),
with one exception: the material listed below is Code Components extracted from
an IETF document and stays under the Revised BSD License of the IETF Trust Legal
Provisions (TLP 5, Section 4.c). The license, its copyright line, its conditions
and its disclaimer are reproduced in full.

## RFC 8613 — Object Security for Constrained RESTful Environments (OSCORE)

- **File:** `packages/oscore/oscore_wbtest.mbt`
- **Reproduced:** the Appendix C vectors C.1, C.2, C.3, C.4, C.5, C.7 and C.8 —
  master secret and master salt, sender and recipient keys, identifier context,
  the IVs and nonces, the plaintext requests and responses, the protected
  messages and the OSCORE option values.
- **Why:** the values are reproduced verbatim so that a wrong alignment in the
  nonce, a swapped key, a missing flag or an extra byte in the AAD fails as a
  byte mismatch, instead of passing as a vague "does not decrypt" at runtime.
- **Not reproduced:** no code, and no other part of the document.

Copyright (c) 2019 IETF Trust and the persons identified as the authors of the code. All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

- Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
- Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
- Neither the name of Internet Society, IETF or IETF Trust, nor the names of specific contributors, may be used to endorse or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

### Why the RFC says "Simplified" and this file says "Revised"

The notice printed in RFC 8613 (June 2019) asks for "Simplified BSD License text
as described in Section 4.e of the Trust Legal Provisions". That was the wording
in force when the RFC was published. On 2021-09-21 the IETF Trust corrected the
name to "Revised BSD License" and stated that the license text itself was
unchanged — the correction renames the license, it does not alter it. The text
above is Section 4.c of TLP 5, which is the text that applies:
<https://trustee.ietf.org/documents/trust-legal-provisions/tlp-5/>.

### How Section 4.e is satisfied

TLP 5, Section 4.e permits either the whole license text or the Section 6.d
notification. Both are present: the whole text above, and this notification at
the top of `packages/oscore/oscore_wbtest.mbt`:

> Copyright (c) 2019 IETF Trust and the persons identified as authors of the code. All rights reserved.
>
> Redistribution and use in source and binary forms, with or without modification, is permitted pursuant to, and subject to the license terms contained in, the Revised BSD License set forth in Section 4.c of the IETF Trust's Legal Provisions Relating to IETF Documents (<https://trustee.ietf.org/license-info>).

## Scope

RFC 8613 is the only document cited by this repository that designates Code
Components, and Section 4.c attaches only to documents that do. The tests also
carry packet bytes that this implementation encodes itself against RFC 7252, and
numeric vectors quoted from RFC 4231 (HMAC-SHA-256) and RFC 5869 (HKDF). None of
those documents designates Code Components — the provision was introduced by the
Trust Legal Provisions in 2015, after they were published — so what appears there
is the protocol's own encoding and the primitives' values, not licensed code.
Nothing from RFC 7252 is reproduced verbatim: the request and response bytes
quoted in the README and the proposal are this repository's output for
`/sensors/temp`, and the ETag is the first four bytes of `SHA-256("21.5 C")`.
