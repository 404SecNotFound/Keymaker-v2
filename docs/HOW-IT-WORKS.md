# How Keymaker Works

A walkthrough of the architecture, the cryptographic pipeline, and the container
format, with diagrams. For the normative byte-level specification, see [`FORMAT.md`](FORMAT.md) for KEYM v1 and [`FORMAT-V2-DESIGN.md`](FORMAT-V2-DESIGN.md), [`FORMAT-V3-DESIGN.md`](FORMAT-V3-DESIGN.md) and [`FORMAT-V4-DESIGN.md`](FORMAT-V4-DESIGN.md) for what the app writes now. This document explains the why, and those are the contract.

- [1. The trust boundary](#1-the-trust-boundary)
- [2. The encryption pipeline](#2-the-encryption-pipeline)
- [3. Key derivation](#3-key-derivation)
- [4. Cipher modes](#4-cipher-modes)
- [5. The container on disk](#5-the-container-on-disk)
- [6. Why the header is authenticated](#6-why-the-header-is-authenticated)
- [7. Decryption and format dispatch](#7-decryption-and-format-dispatch)
- [8. The frozen core](#8-the-frozen-core)
- [9. How this is tested](#9-how-this-is-tested)
- [10. Known limits](#10-known-limits)

---

## 1. The trust boundary

Everything inside the browser tab is the whole system. There is no server component
to compromise and no account to breach, and nothing in the shipped code sends a
request anywhere. That last one is a property of the source rather than a thing the
browser prevents — [what the CSP does not do](#what-the-csp-does-not-do), below, is
precise about the difference.

```mermaid
flowchart TB
    subgraph device["Your device"]
        subgraph tab["Browser tab — the entire application"]
            input["Password, key file, plaintext"]
            crypto["WebCrypto + hash-wasm + noble-ciphers"]
            output["KEYM container"]
            input --> crypto --> output
        end
        disk["Local disk / clipboard / printed QR"]
        output --> disk
    end

    net(["Any network"])
    tab -.->|"page: connection APIs blocked"| net

    style net stroke-dasharray: 5 5
```

Some of this is enforced by the browser; the rest is a property of the source.
The difference matters, and the section after the table is about where the line is:

| Mechanism | Effect |
|---|---|
| `output: 'export'` | No server runtime exists. The build is static files. |
| `default-src 'none'` | Nothing loads unless explicitly allowed. |
| `connect-src 'none'` | In the page, `fetch`, XHR, EventSource, WebSocket and `sendBeacon` are blocked — including to our own origin. Does not cover resource loads, and is not inherited by workers; see below. |
| `worker-src 'self'` | Only same-origin worker scripts. A `blob:` or `data:` worker — the way injected script would try to escape the policy — will not start. |
| No third-party assets | No fonts, analytics, or CDN scripts to phone home. |
| Per-file script hashes | Inline scripts are pinned by SHA-256; injected ones will not run. |

The build fails closed. `scripts/apply-csp-hashes.mjs` refuses to emit a bundle whose
`script-src` still contains `'unsafe-inline'`, and equally refuses one that has lost
`'wasm-unsafe-eval'` — because without that token, Argon2id cannot instantiate its
WebAssembly module and would fail silently at runtime.

### What the CSP does not do

This document used to call zero-egress *structural* — the browser making
transmission impossible rather than us choosing not to. That was wrong, in two
separate ways, and both are worth stating plainly because the claim is the
reason someone would trust this with a seed phrase.

**1. `connect-src` governs connection APIs, not all network traffic.**

`connect-src 'none'` blocks `fetch`, XHR, WebSocket, EventSource and
`sendBeacon`. It says nothing about loading a *resource*, and a resource URL can
carry data. The policy still allows `img-src 'self'`, `script-src 'self'` and
`font-src 'self'`, and does not restrict top-level navigation.

Measured against the production export, Chromium:

```
fetch("/icon-192.png?exfil=…")                 BLOCKED TypeError
new Image().src = "/icon-192.png?exfil=…"      request left the browser
```

The image fails to decode, which is irrelevant — the GET was made, and the
query string is now in the host's access log. One line of JavaScript, no
connection API involved.

**2. A `<meta>`-tag policy does not reach workers.**

The policy ships as a `<meta http-equiv>` tag, because a static host cannot send
response headers. A worker fetched over HTTP takes its policy from its own
response headers, and a static host sends none, so the worker runs with no CSP
at all:

```
page   fetch: BLOCKED TypeError
worker fetch: ALLOWED 200
```

Key derivation runs in a worker, so even the directive that does work does not
cover the code handling your password.

**So what is actually true?**

No CSP available on a static host makes this app structurally incapable of
transmitting data. What is true is narrower and still worth something:

- **There is no telemetry and no transmitting code.** That is a fact about the
  source, not about the browser.
- **You can check it.** The build is reproducible and the manifest is signed, so
  you can check that the files you download are the ones the repository builds,
  and the repository is readable.
- **The policy still raises the cost.** `connect-src 'none'` removes the
  convenient channels; `script-src` hashes stop injected inline script from
  running at all; `worker-src 'self'` stops injected script starting a `blob:`
  worker. An attacker needs code shipped inside the bundle — a supply-chain
  compromise — which is exactly what reproducible builds are for.

The honest summary is **auditable, not structural**. A `Content-Security-Policy`
*header* would close the worker half and is the reason to move to
header-capable hosting; it would still not close the `img-src` channel, because
the app genuinely needs to load its own images.

---

## 2. The encryption pipeline

One pass, from typed password to finished container.

This section describes KEYM v1, the first container format, which the app still reads
but no longer writes. The app writes KEYM v3, and KEYM v4 when asked to hide the size.
In those, the key file is hashed with a domain label and length-prefixed beside the
password, the KDF output unwraps a random 32-byte master key held in a slot, and the
payload is sealed in 1 MiB chunks. FORMAT-V2-DESIGN.md sections 4 and 5 specify this,
and RECOVERY.md lists the differences in one table.

```mermaid
flowchart TD
    pw["Password"] --> nfc["NFC normalize, then UTF-8 encode"]
    kf["Key file bytes, optional"] --> concat
    nfc --> concat["material = password bytes<br/>followed by key file bytes"]

    salt["CSPRNG salt<br/>16 B for PBKDF2, 32 B for Argon2id"] --> kdf
    concat --> kdf{"KDF"}

    kdf -->|"kdf_id 0"| pbkdf2["PBKDF2-HMAC-SHA-256<br/>1,000,000 iterations"]
    kdf -->|"kdf_id 1"| argon["Argon2id<br/>t, m, p configurable"]

    pbkdf2 --> master["master key, 32 B"]
    argon --> master

    master --> sel{"cipher_id"}
    sel -->|"0 or 1"| direct["Use master key directly"]
    sel -->|"2 chained"| hkdf["HKDF-SHA-256 split<br/>into two subkeys"]

    direct --> aead["AEAD encrypt"]
    hkdf --> aead

    hdr["Header bytes<br/>magic .. last nonce"] -->|"as AAD"| aead
    pt["Plaintext"] --> aead
    aead --> out["header, then ciphertext, then tags"]
```

Two details in that diagram carry real weight:

**NFC normalization.** A password containing `é` can be encoded as one code point or
as `e` plus a combining accent. macOS and iOS often produce the second form. Without
normalization, the same typed password derives a different key on a different
platform, and the file simply will not open. Keymaker normalizes to NFC before
derivation. The legacy IttyBitz core does not — that gap is one of the reasons v2
exists.

**Key file in v1.** In KEYM v1 the key file is appended after the password bytes,
matching the legacy convention. That let two different password and key file pairs
give the same KDF input (KM-05 in SECURITY-AUDIT.md). From v2 on the key file is
hashed first and both inputs are length-prefixed, so that cannot happen. The key file
is a second factor, not a replacement for a password.

---

## 3. Key derivation

The KDF is the only thing standing between a stolen container and its plaintext. Its
entire job is to make each password guess expensive.

| | PBKDF2-HMAC-SHA-256 | Argon2id |
|---|---|---|
| Cost model | CPU time only | CPU time **and** memory |
| Default | 1,000,000 iterations | t=3, m=64 MiB, p=4 |
| Salt | 16 B | 32 B |
| Output | 32 B | 32 B |
| Implementation | WebCrypto (native) | hash-wasm (WebAssembly) |
| GPU/ASIC resistance | Weak — parallelizes well | Strong — memory bandwidth bound |
| Needs `wasm-unsafe-eval` | No | **Yes** |

PBKDF2 is fast to attack in parallel: a GPU can run thousands of guesses at once
because each one needs almost no memory. Argon2id forces every guess to allocate and
randomly traverse its memory budget, so an attacker's parallelism is capped by memory
bandwidth rather than by core count. Raising the memory slider raises the attacker's
cost far more than it raises yours, because you pay it once and they pay it per guess.

PBKDF2 remains available because it needs no WebAssembly, which matters in locked-down
environments — and because the legacy format uses it.

---

## 4. Cipher modes

```mermaid
flowchart LR
    subgraph single["cipher_id 0 or 1 — single AEAD"]
        direction LR
        p1["plaintext"] --> c1["AES-256-GCM<br/>or ChaCha20-Poly1305"] --> o1["ciphertext + 16 B tag"]
    end
```

```mermaid
flowchart LR
    subgraph chained["cipher_id 2 — chained"]
        direction LR
        mk["master key"] --> h1["HKDF info=<br/>keymaker-aes"] --> k1["AES subkey"]
        mk --> h2["HKDF info=<br/>keymaker-chacha"] --> k2["ChaCha subkey"]
        p2["plaintext"] --> inner["AES-256-GCM"]
        k1 --> inner
        inner --> mid["inner ciphertext + tag"]
        mid --> outer["ChaCha20-Poly1305"]
        k2 --> outer
        outer --> o2["final ciphertext + 32 B tags"]
    end
```

Chained mode is defense in depth against *cryptanalysis*, not against a weak password
— the KDF is still the bottleneck if the password is guessable. Its value is that a
break in one AEAD construction is not enough. The two keys come from independent HKDF
labels, so recovering one reveals nothing about the other.

Cost is 32 bytes of tags instead of 16, plus one extra pass over the data.

Decryption runs the chain in reverse: verify and decrypt the ChaCha layer, then the
AES layer. Each layer authenticates before it decrypts, so tampered data is rejected
at the outer layer without the inner key ever being applied.

---

## 5. The container on disk

This section shows the KEYM v1 header. KEYM v2, v3 and v4 use a shorter core header followed by a slot table. The Docs chapter's wire diagram and FORMAT-V3-DESIGN.md section 3 show the v3 layout.

Every KEYM file starts with a header that states exactly how it was made. Header
length depends on the KDF, because Argon2id needs more parameter bytes and a longer
salt.

**PBKDF2 header — 40 bytes, or 52 with a chained cipher**

```
 offset  0        4  5  6  7            11 12              28            40
         +--------+--+--+--+-------------+--+----------------+-------------+
         | "KEYM" |01|00|cc| iterations  |fl|   salt (16 B)  | nonce(s)    | ciphertext...
         +--------+--+--+--+-------------+--+----------------+-------------+
          magic    |  |  |   uint32 BE    |                    12 B, or
                   |  |  cipher_id        flags               24 B chained
                   |  kdf_id = 0x00
                   version = 0x01
```

**Argon2id header — 59 bytes, or 71 with a chained cipher**

```
 offset  0        4  5  6  7    9         13 14              47           59
         +--------+--+--+--+----+----------+--+--+------------+------------+
         | "KEYM" |01|01|cc| t  | memory   |p |fl| salt (32 B)| nonce(s)   | ciphertext...
         +--------+--+--+--+----+----------+--+--+------------+------------+
                            u16   u32 KiB  u8  flags           12 B, or
                                                               24 B chained
```

All multi-byte integers are big-endian. `cc` is the cipher id: `00` AES-256-GCM,
`01` ChaCha20-Poly1305, `02` chained. The flags byte currently carries one bit — a
hint that a key file was used — with the rest reserved and required to be zero.

Encrypted **text** in KEYM v1 is base64 prefixed `KEYM1:`. From v2 on it is prefixed `keym2:`. Encrypted **files** get the `.keym` extension.

---

## 6. Why the header is authenticated

The header is not merely written to the file. Every byte of it, from the magic through
the final nonce, is fed to each AEAD layer as **additional authenticated data**.

```
    <------------- AAD: the entire header ------------->
    +--------+----+----+-----------+----+------+--------+-------------------+
    | "KEYM" | ver| kdf| kdf params|flag| salt | nonces |    ciphertext     |
    +--------+----+----+-----------+----+------+--------+-------------------+
                                                        <---- encrypted ---->
                                                        <-- authenticated -->
```

AAD is covered by the authentication tag but is not encrypted. That combination is
exactly what a self-describing format needs: the parameters must be readable before
you hold the key, and they must be unforgeable once you do.

Without this, the header would be attacker-controlled metadata. Consider what an
attacker who can modify a stored file could otherwise do:

```mermaid
flowchart TD
    A["Attacker edits stored container"] --> B{"Header covered by AAD?"}
    B -->|"No"| C["Rewrite kdf_id 1 to 0<br/>Rewrite iterations to 1"]
    C --> D["Victim decrypts successfully.<br/>Key was derived cheaply.<br/>Attacker brute-forces offline."]
    B -->|"Yes — Keymaker"| E["Tag verification fails"]
    E --> F["Decryption refused.<br/>No downgrade, no oracle."]
```

That is the attack the AAD rule closes. A downgrade to PBKDF2-with-one-iteration would
be invisible to the user — the file would still open, and the password would still be
correct — while reducing an offline attack from infeasible to trivial. Because the
parameter bytes are authenticated, any such edit invalidates the tag and the file is
rejected outright.

The same protection covers the salt, the nonces, and the key-file flag.

---

## 7. Decryption and format dispatch

Keymaker reads six container formats, KEYM v1, v2, v3 and v4 and the legacy IttyBitz v1 and headerless v0. Detection is by magic bytes and the version byte, and the result is reported to the interface so it can tell you what it opened.

```mermaid
flowchart TD
    in["Input bytes"] --> sniff{"First 4 bytes"}

    sniff -->|"'KEYM'"| v{"version byte"}
    v -->|"0x01"| keym["Parse KEYM v1 header<br/>keymaker-crypto.ts"]
    v -->|"0x02, 0x03, 0x04"| keym2["Parse KEYM v2, v3 or v4<br/>keym-v2.ts"]
    v -->|"other"| err["Reject an unknown version"]

    sniff -->|"'IBTZ'"| ibtz["Legacy IttyBitz v1<br/>frozen crypto.ts"]
    sniff -->|"anything else"| v0["Legacy headerless v0<br/>salt 16 B, IV 12 B, ciphertext<br/>frozen crypto.ts"]

    keym --> derive["Derive key using the<br/>parameters from the header"]
    derive --> verify{"AEAD verify"}
    verify -->|"pass"| pt["Plaintext"]
    verify -->|"fail"| generic["Generic error"]

    ibtz --> legacy["PBKDF2 1M + AES-256-GCM<br/>no AAD, no NFC"]
    v0 --> legacy
    legacy --> pt
```

Note the single generic error path. Keymaker does not distinguish "wrong password"
from "corrupted file" in its messaging, because a system that does becomes an oracle:
an attacker probing a container could learn which guesses were structurally valid.

Legacy containers are handled by the frozen core with their original behavior intact —
no AAD, no NFC normalization — because changing any of that would break files people
already hold.

---

## 8. The frozen core

`src/lib/crypto.ts` is frozen. It implements the IttyBitz v0 and v1 formats and is not
modified, because every byte of its behavior is a promise to someone holding a file
encrypted years ago.

New work happens in `src/lib/keymaker-crypto.ts`. The two coexist:

```mermaid
flowchart LR
    ui["Encryptor UI"] --> km["keymaker-crypto.ts and keym-v2.ts<br/>KEYM v1 to v4"]
    km -->|"legacy input detected"| frozen["crypto.ts<br/>IBTZ v0/v1 — frozen"]
    km --- kmt["test:keymaker<br/>container suite and frozen corpus"]
    frozen --- ft["test:crypto<br/>45 checks, no dependencies"]
```

The two test suites are deliberately separate in CI. `crypto-regression.yml` runs
without `npm ci` at all — the frozen core has zero dependencies, so the job that
guards your ability to decrypt old files never executes a single third-party install
script.

---

## 9. How this is tested

```mermaid
flowchart TD
    subgraph corpus["Fixture corpus — append-only"]
        f1[".keym vectors<br/>KEYM v1 to v4"]
        f2[".ibitz vectors<br/>from shipped releases"]
    end

    corpus --> dec["Must still decrypt"]

    subgraph live["Live round-trips"]
        r1["Every KDF x cipher combo"]
        r2["With and without key file"]
        r3["Unicode, binary, seed phrases"]
    end

    subgraph reject["Must be rejected"]
        x1["Wrong password"]
        x2["Wrong or missing key file"]
        x3["Tampered ciphertext"]
        x4["Tampered header byte — any"]
        x5["Truncated input"]
    end

    dec --> ci["CI gate on every push"]
    live --> ci
    reject --> ci
```

The fixture corpus is **append-only**. An existing fixture is never modified or
deleted, because each one is a standing assertion that a file encrypted by a shipped
version still opens today. Fixture credentials are published test values and must
never be used for real data.

The tamper tests are exhaustive over header positions: flipping *any* byte of the
settings block must produce a rejection. That is what turns the AAD rule from a design
intention into a verified property.

---

## 10. Known limits

Stated plainly, because a security tool that overstates itself is worse than one that
does less.

| Limit | Detail |
|---|---|
| Memory hygiene is best-effort | Buffers are zero-filled after use, but JavaScript's garbage collector may have already copied them. This cannot be fully solved in a browser. |
| Clipboard clearing is best-effort | The 60-second auto-clear depends on the page keeping permission; browsers may refuse. |
| Streaming only where the browser can save to a file you choose | By default files are processed whole, in memory, with a 100 MB cap, and that is a peak-memory cost of several times the file size. A browser with a save dialog and a worker (desktop Chromium, such as Chrome and Edge) instead encrypts a file of up to 1 GB, and opens a KEYM v2 or later backup of up to 1 GB, a chunk at a time, straight to a file you choose. Firefox and Safari have no save dialog and stay at 100 MB. KEYM v1 and IttyBitz files are one block by format and stay at 100 MB everywhere. Verify only checks a backup of up to 1 GB in any browser with a worker. Nothing is saved until the file is complete. |
| The served bundle is the trust anchor | Loading over the network means trusting the host that served it. For high-value secrets, use a copy you have verified and keep offline. |
| Argon2id needs WebAssembly | Environments that forbid WASM must fall back to PBKDF2. |
| A compromised device defeats everything | Keyloggers, malicious extensions, and screen capture are all outside what any in-browser tool can defend against. |

---

## Reference

| Primitive | Standard | Implementation |
|---|---|---|
| AES-256-GCM | NIST SP 800-38D | WebCrypto |
| ChaCha20-Poly1305 | RFC 8439 | @noble/ciphers |
| Argon2id | RFC 9106 | hash-wasm |
| PBKDF2-HMAC-SHA-256 | RFC 8018 | WebCrypto |
| HKDF-SHA-256 | RFC 5869 | WebCrypto |
| BIP-39 | BIP-0039 | in-repo wordlist and checksum |
| Standard SeedQR | SeedSigner specification | in-repo encoder |
