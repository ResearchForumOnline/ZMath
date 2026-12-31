# ZMath Local: independent preservation release

**By Shafaet Brady Hussain.** A self-hosted browser app for encrypted files and
messages, preserved after the original hosted services were retired. No main
node, login, API key, hosted database, subscription or company endpoint is needed.

> **[No use by Anthropic or Claude](https://github.com/ResearchForumOnline/ResearchForumOnline/blob/main/NO-CLAUDE.md)**
>
> Please do not send my ZMath work to Claude or use it to train or evaluate Anthropic models. Where an existing licence or the law permits a use, this is a voluntary request.

## Run locally

**[Open the static browser app](https://researchforumonline.github.io/ZMath/)**
or **[download the independent release](https://github.com/ResearchForumOnline/ZMath/releases/tag/v1.1.0)**.
GitHub Pages delivers public static assets; your selected files and recovery
factors are processed locally in the browser. Self-host the same files using
the instructions below to control delivery as well.

Install Python 3, then run in this directory:

```sh
python -m http.server 8765 --bind 127.0.0.1
```

Open `http://127.0.0.1:8765/` in a modern browser. The server only delivers these
static files. Files, passphrases, pattern data and message contents are processed
in the browser and are not uploaded. After the page has loaded it makes no API
calls. Use localhost or HTTPS: Web Crypto and JavaScript modules need a supported
secure context; double-clicking the HTML file is not the recommended route.

The UI has no dependencies, remote fonts, analytics, persistent key store, or
accounts. It uses in-memory inputs and local downloads. Clearing the page does
not guarantee erasure of every browser or operating-system memory copy.

## New in 1.1: Dual Key and signed-envelope preservation

**[Open the standalone dual-key vault](https://researchforumonline.github.io/ZMath/dual-key/)**
for private notes and attachments. It preserves the original `.zmath` Shield
profile: passphrase encryption inside a separately derived visual-pattern layer.
The original module and six-test suite are unchanged. A new local interface adds
file/pasted-JSON recovery, generated passphrases, safe attachment downloads,
visible progress, clear actions and a synthetic self-test.

The grid has fewer than one million possible 6–9-point sequences, under 20 bits
before user bias; a strong unique passphrase provides the main strength. Two
AES-256-GCM layers do not mean AES-512. See the
[dual-key format and compatibility guide](dual-key/README.md).

The [preserved signed-envelope core](preserved/protected-mail/README.md) matches
the hashes in the published protected-communications paper. It uses two random
AES keys, P-256 ECDH/HKDF device wrapping and ECDSA signatures. This is reviewed
historical/experimental source with portable synthetic tests, not a mail
service, verified identity directory or post-quantum protocol.

## Protect and restore

1. Generate or enter a unique passphrase of at least 14 characters. Save it safely.
2. Optionally choose a pattern/key file. Exactly the same bytes will be required
   when opening the resulting container.
3. Select a file and choose **Encrypt file**, or use **Messages** for text.
4. Keep the container, passphrase and factors separately. There is no recovery
   service or administrator who can reset a forgotten secret.
5. To restore, supply the same factors and choose the corresponding decrypt action.

File plaintext is limited to 50 MiB; JSON inputs are bounded at 72 MiB. Pattern
and external factor inputs are each limited to 1 MiB. Messages are limited to
12 KiB. All restored files download as attachments; the app does not execute or
preview them. The actual filename, size, timestamp, cryptographic identifiers
and optional factor commitment remain visible in container metadata.

## Profiles and compatibility

| Profile | Behavior |
| --- | --- |
| `ZMATH-PBKDF2-HKDF-AESGCM-2` | Default new-container profile: PBKDF2-HMAC-SHA-256 at 600,000 iterations, HKDF-SHA-256 and AES-256-GCM. Optional pattern file. |
| `ZSHIELD-PBKDF2-AESGCM-1` | Earlier ZShield containers can be opened using the preserved legacy derivation. |
| `ZMATH-PBKDF2-HKDF-AESGCM-QPUFACTOR-3` | Optional additional local factor. Historic identifier retained; the app neither contacts a quantum service nor attests the factor's origin. |

An optional external factor can be any nonempty local secret file. Select the
legacy ZQF1 option only for a structured factor file from an older deployment.
The preserved parser checks its internal commitments and structure. Self-reported
hardware/simulator evidence is **not independent attestation**. No quantum advantage,
QKD, new base cipher or post-quantum public-key security is claimed.

Messages keep `ZSHIELD1:` and `matrix-message` identifiers for compatibility.
New message headers identify transport as `offline`; this app is not a Matrix
client and does not supply a messaging transport. Share an encrypted envelope
using a channel of your choice and share secret factors separately.

Older `zmath_restore` Portable/Exclusive envelopes have a different JSON shape
and are deliberately rejected here. Server-bound Exclusive files cannot be
restored merely by removing the endpoint: the original server factor remains
necessary. Do not discard the original recovery material.

## Source custody and checks

`zshield-core.js`, its regression test and public known-answer vector are copied
byte-for-byte from the reviewed local public-web snapshot evaluated in the
18 August 2026 ZME1 paper. The core SHA-256 remains
`c48b5af56a50a2c75f682d56843fdc9a82da7714cda1ddee602c5620fa5df8d6`.
`PROVENANCE.json` records source-relative paths and exact hashes. These source
snapshots are preserved, not claimed to be newly invented cryptographic primitives.
The added Shield vault and signed-envelope snapshots are independently listed
in that manifest; their formats are distinct from the current ZME1 file/message
format. No original recovery factors or private production services are bundled.

Run with Node.js 22 or later; no package installation is needed:

```sh
npm test
python scripts/verify_archive.py
python scripts/build_release.py
```

The suite covers file/message round trips, legacy known-answer compatibility,
wrong factors, authenticated metadata tampering, resource bounds, external-factor
contracts, local UI actions and the absence of network APIs. These are author-side
regression tests, not independent cryptographic certification or assurance that
your browser, computer, passphrase or delivery channel is secure.

## Licence

[ZMath Dual Key Licence 1.0](dual-key/LICENSE.md) is an additional offer
for the original Dual Key vault and the specified CallChat integration.
Noncommercial use is free. Organisations below US$1 million annual profit
can trial commercial deployment for 12 months. The perpetual commercial
licence is a one-time US$1 million per organisation for those at or above
that threshold or continuing after trial. Joining a hosted CallChat meeting
does not start a trial. Existing rights and licences continue independently.

I use **ZMath** for my whole body of original published work. The
[ZMath licence](LICENSE) gives the UK Government, Ministry of Defence and UK
Armed Forces free worldwide permission to use that work for official purposes.
It covers my contributions across projects, including Zero Boundary Algebra,
V14 Bit Binary, ZMath Code and this app, to the extent I can license them.

**Existing open-source licences stay in force.** The separate
[ZMath Code project](https://github.com/ResearchForumOnline/ZMath-Code/blob/main/LICENSE)
keeps Apache 2.0 for its original software. ZMath Local uses the custom terms
in this repository. Earlier PolyForm Noncommercial permissions, Creative
Commons licences, third-party rights and rights under law remain intact.

For any use that still needs my permission, ask me in writing first. My
Claude opt-out is voluntary wherever a use is already permitted. See
[NOTICE](NOTICE) for the earlier grants and source credits.

The [research repository](https://github.com/ResearchForumOnline/research) remains
the home of the papers and public reproducibility companions. Historical website
material is preserved in the [QuantumEncryption1 historical archive](archive/quantumencryption1/index.html).
It does not establish current services, certifications or hardware claims.
