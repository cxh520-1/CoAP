# Third-party notices

This repository is distributed under the Apache License, Version 2.0 (`LICENSE`),
with one exception: the material listed below is reproduced from IETF documents.
It carries the copyright line each document prints, the IETF Trust's Revised BSD
License conditions and disclaimer, and — in the test files that hold it — the
notification that TLP 5, Section 6.d allows in place of the whole text.

| File | Document | Reproduced |
|---|---|---|
| `packages/oscore/oscore_wbtest.mbt` | RFC 8613, July 2019 | Appendix C vectors C.1, C.2, C.3, C.4, C.5, C.7, C.8 |
| `cmd/demo/main.mbt` | RFC 8613, July 2019 | C.1's master secret and master salt, used as inputs |
| `packages/crypto/crypto_wbtest.mbt` | RFC 5869, May 2010 | Appendix A.1: IKM, salt, info, L, PRK, OKM |
| `packages/crypto/crypto_wbtest.mbt` | RFC 4231, December 2005 | Test cases 2 and 6: key, data, HMAC-SHA-256 value |
| `packages/stream/stream_wbtest.mbt` | RFC 8323, February 2018 | Figure 5's frame: the three octets `01 43 7f`, asserted as `01437f` |

Three test files open with that notification: `oscore_wbtest.mbt` for RFC 8613,
`crypto_wbtest.mbt` for RFC 5869 and RFC 4231, `stream_wbtest.mbt` for RFC 8323.
Section "License text" below holds one copy of the conditions that apply to all
four documents.

## RFC 8613 — OSCORE

- **Reproduced:** the Appendix C vectors C.1, C.2, C.3, C.4, C.5, C.7 and C.8 —
  master secret and master salt, sender and recipient keys, identifier context,
  the IVs and nonces, the plaintext requests and responses, the protected
  messages and the OSCORE option values.
- **Why:** the values are reproduced verbatim so that a wrong alignment in the
  nonce, a swapped key, a missing flag or an extra byte in the AAD fails as a
  byte mismatch, instead of passing as a vague "does not decrypt" at runtime.
- **Not reproduced:** no code, and no other part of the document. C.6 is the
  seventh request vector and is the one this list leaves out: the tests assert
  C.4, C.5, C.7 and C.8 for requests and responses, but no test carries C.6's
  `kid context` message, so its values are neither copied nor claimed.
- **Also present in `cmd/demo/main.mbt`:** the demonstration builds its OSCORE
  context from C.1's master secret and master salt so that the printed bytes can
  be compared with the appendix by anyone who has it open. The secret and the
  salt are the document's values; every byte printed after them is this
  implementation's output.

The copyright line the document prints:

> Copyright (c) 2019 IETF Trust and the persons identified as the document authors. All rights reserved.

## RFC 5869 — HMAC-based Extract-and-Expand Key Derivation Function (HKDF)

- **Reproduced:** Appendix A.1, Test Case 1 — the 22 octet IKM of `0x0b`, the
  13 octet salt, the 10 octet info, L = 42, and the resulting PRK and OKM.
- **Why:** HKDF is what OSCORE derives its keys with. Pinning the appendix's
  values means a mistake in the extract or expand step fails on a known answer
  rather than on an interop trace that is harder to read.
- **Not reproduced:** no code, and no part of the document other than A.1.

The copyright notice the document prints, verbatim:

> Copyright (c) 2010 IETF Trust and the persons identified as the document authors. All rights reserved.
>
> This document is subject to BCP 78 and the IETF Trust's Legal Provisions Relating to IETF Documents (http://trustee.ietf.org/license-info) in effect on the date of publication of this document. Please review these documents carefully, as they describe your rights and restrictions with respect to this document. Code Components extracted from this document must include Simplified BSD License text as described in Section 4.e of the Trust Legal Provisions and are provided without warranty as described in the Simplified BSD License.

Which provisions that sentence points at:

- **TLP 4.0** was the version in effect in May 2010. It was published and took
  effect on 2009-12-28 and was obsoleted on 2015-03-25
  ([archive](https://trustee.ietf.org/documents/trust-legal-provisions/)). Its
  Section 4.c is the license grant and carries the BSD text, Section 4.e permits
  either that whole text or the legend in Section 6.d as the notice, and Section
  4.b only states which text counts as a Code Component. TLP 5.0 keeps the same
  numbering and the same text; the license was called "Simplified BSD" in both
  until the correction of 2021-09-21 described below.
- **Code Components 3.0**, effective 2009-04-23, lists what counts as a Code
  Component, in its own order: ABNF definitions, ASN.1 modules and structures,
  MIB and PIB modules, TLS presentation syntax, XDR, XML schemas, DTDs and
  RelaxNG definitions, **tables of values**, classical programming code, YANG,
  JSON and CBOR
  ([list](https://trustee.ietf.org/documents/trust-legal-provisions/code-components-list-3/)).
  A table of input and output values is therefore a Code Component, and the
  appendix above is one.
- The license text below is Section 4.c of TLP 5, which is where the same
  conditions live today. The document's own wording says "Simplified BSD
  License"; the Trust corrected that name on 2021-09-21, stating that the text
  itself was always the Revised BSD License and has not changed (see "Simplified"
  and "Revised" below).

## RFC 4231 — Identifiers and Test Vectors for HMAC-SHA-224, HMAC-SHA-256, HMAC-SHA-384, and HMAC-SHA-512

- **Reproduced:** Test Case 2 (key `Jefe`, the 28 octet data, and the
  HMAC-SHA-256 value) and Test Case 6 (the 131 octet key, its data, and the
  HMAC-SHA-256 value).
- **Why:** the same reason as RFC 5869 — a known answer from the document that
  defines the construction. Test 6 exists because a key longer than the block
  size has to be hashed first, which is the case a short-key test never reaches.
- **Not reproduced:** no code, and no other test case.

RFC 4231 (December 2005) predates the Trust Legal Provisions and carries no
sentence about Code Components. What it prints is its Full Copyright Statement,
reproduced here verbatim:

> Copyright (C) The Internet Society (2005).
>
> This document is subject to the rights, licenses and restrictions contained in BCP 78, and except as set forth therein, the authors retain all their rights.
>
> This document and the information contained herein are provided on an "AS IS" basis and THE CONTRIBUTOR, THE ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE INTERNET SOCIETY AND THE INTERNET ENGINEERING TASK FORCE DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT THE USE OF THE INFORMATION HEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.

Because that statement is shorter than the conditions the Trust applies to
documents published later, this repository also applies the Revised BSD
conditions below to the values taken from RFC 4231. A reader who holds that BCP
78 alone governs, and a reader who holds that the Trust's current terms govern,
both find the copyright line, the conditions and the disclaimer satisfied.

## RFC 8323 — CoAP over TCP, TLS, and WebSockets

- **Reproduced:** the frame in Figure 5 — Len 0, TKL 1, code 2.03 (`0x43`),
  token `7f`, no options and no payload — whose three printed octets are
  `01 43 7f`, asserted as `01437f`. Those same octets are what this encoder emits
  for that message, which is precisely what the assertion checks. A TCP frame has
  no Type field: the `Non` that the test passes to the message constructor fills
  an internal field only and contributes nothing to these octets.
- **Why:** the figure is the one place the document fixes a frame's byte layout
  end to end, so a wrong length field, a wrong token length or a stray option
  marker fails against it at the point where the specification leaves nothing to
  interpret.
- **Not reproduced:** no code, no ABNF and no table from the document.

The copyright line the document prints, verbatim:

> Copyright (c) 2018 IETF Trust and the persons identified as the document authors. All rights reserved.
>
> This document is subject to BCP 78 and the IETF Trust's Legal Provisions Relating to IETF Documents (https://trustee.ietf.org/license-info) in effect on the date of publication of this document. Please review these documents carefully, as they describe your rights and restrictions with respect to this document. Code Components extracted from this document must include Simplified BSD License text as described in Section 4.e of the Trust Legal Provisions and are provided without warranty as described in the Simplified BSD License.

Which provisions that sentence points at:

- **TLP 5.0** was the version in effect in February 2018 — it took effect on
  2015-03-25 and superseded TLP 4.0
  ([archive](https://trustee.ietf.org/documents/trust-legal-provisions/)). Its
  Section 4.c licenses Code Components, Section 4.e allows either the whole text
  or the legend in Section 6.d, and §6.d is that legend. The numbering is the
  same as in TLP 4.0, which governs the older documents listed here.
- The figure states its message as a sequence of octet values. **Code Components
  3.0** lists **tables of values** among the Code Components, so the octets are
  treated as one here rather than argued about.
- The document's own wording says "Simplified BSD License", the name in force in
  2018; the Trust corrected that name to "Revised BSD License" on 2021-09-21,
  stating that the text itself was always the Revised BSD License and has not
  changed (see "Simplified" and "Revised" below).

## License text — Revised BSD, TLP 5 Section 4.c

The four copyright lines above belong to the four documents; the conditions and
the disclaimer are common to all of them:

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

- Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
- Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
- Neither the name of Internet Society, IETF or IETF Trust, nor the names of specific contributors, may be used to endorse or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

## Two wordings for the same line

The Trust's provisions use two different phrases for the copyright holder, and
both appear in this repository, each where it belongs:

- The notice each RFC prints — the line the first condition above requires
  retaining — reads "the persons identified as **the document authors**". The
  four lines quoted above are that notice, verbatim, for each document.
- The BSD text in Section 4.c and the notification in Section 6.d read "the
  persons identified as **authors of the code**". The three test files carry the
  Section 6.d notification, so their copyright line uses that phrase.

Neither is a paraphrase of the other; they are the two wordings the Trust itself
prints. A reader comparing a test file against the RFC it cites will find the
difference, which is why it is stated here rather than left to be noticed.

## How the notice requirement is met

TLP 5, Section 4.e allows either the whole license text or the Section 6.d
notification. Both are present for every document listed above:

1. **Whole text:** this file — the copyright lines, the three conditions and the
   disclaimer.
2. **Notification in the file that holds the material:**
   `packages/oscore/oscore_wbtest.mbt`, `packages/crypto/crypto_wbtest.mbt` and
   `packages/stream/stream_wbtest.mbt` open with it, so a file copied out of the
   repository is self-explanatory.

Binary redistribution: the second condition above applies as written. A binary
distribution of this library has to ship this file with it; the repository itself
produces no binaries that embed the values.

## "Simplified" and "Revised"

RFC 5869 (2010), RFC 8323 (2018) and RFC 8613 (2019) ask for the "Simplified BSD
License text as described in Section 4.e of the Trust Legal Provisions". That was
the name printed when they were published. On 2021-09-21 the IETF Trust corrected
it, noting that "in prior versions of these provisions, the software license was
erroneously called the 'Simplified BSD License' rather than the 'Revised BSD
License'" and that "the license text itself was always that of the Revised BSD
License and has not changed". The text in this file is Section 4.c of TLP 5, the
current expression of the same terms:
<https://trustee.ietf.org/documents/trust-legal-provisions/tlp-5/>.

## Scope — what is not reproduced from an IETF document

Everything else in this repository is original work under Apache-2.0. The
borderline cases, stated so that no reader has to guess:

- **RFC 7252 packet bytes** in `README` and `docs/proposal.md` are this
  implementation's own output for `/sensors/temp`; the ETag is the first four
  bytes of `SHA-256("21.5 C")`. No example from RFC 7252 is copied.
- **RFC 8323 Figure 5** appears in `packages/stream/stream_wbtest.mbt` as the
  assertion `01437f`: three octets, which are the frame the figure prints and
  also this encoder's output for that message. That one figure is covered by the
  RFC 8323 notice above; no ABNF, no table and no code from RFC 8323 is
  reproduced, and no other example from it is used.
- **FIPS 197 and FIPS 180-4** vectors in `packages/crypto` are NIST publications,
  which are works of the United States Government and are not subject to
  copyright in the United States. They are not IETF material and are not covered
  by the notices above.
- **TLS 1.2 PRF and key-block vectors** in `packages/tls/tls_wbtest.mbt` were
  computed locally from the definition in RFC 5246 with Python's `hmac` and
  `hashlib`, then asserted. They are this repository's output, not values copied
  from a document.
