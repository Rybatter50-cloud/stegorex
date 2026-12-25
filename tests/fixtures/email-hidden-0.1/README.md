# EML hidden MIME part stego fixture family — 0.1

> **1.4.1 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `email-hidden-01` (stegorex-red PLAN-detection-coverage.md,
Wave 2): the commodity hidden-part technique — an additional MIME part
carrying the base64 STGS container (application/octet-stream, NO
filename, RFC 2045 76-char base64 lines) inserted before the closing
boundary. Mail clients ignore application/octet-stream parts they have no
handler for, so the message reads normally while the hidden part carries
the payload. Fifth family of Wave 2.

Detector result (default invocation, tool 1.1.0): **ZERO DELTA — full
evasion (GAP-010 accepted on the red side; the strongest gap class,
GAP-003/GAP-005 precedent).**

- Pristine: verdict CLEAN (EMAIL-CHECKS ran, 2 parts).
- Attacked: verdict CLEAN (EMAIL-CHECKS ran, 3 parts — the hidden part is
  parsed but never flagged).

Why the battery is blind: the part is deliberately bare (no filename, so
`EMAIL-004` does not fire) and the STGS magic is not recognized
post-decode (so `EMAIL-002`'s chain does not fire). The hidden-part
technique was listed for email in the coverage campaign gap analysis
("header injection / hidden MIME parts"); the header-injection variant
(EMAIL-001) remains a future option.

Under the Wave 2 posture (maintainer direction, 2026-12-23): an evading
encoder is a novelty signal — recorded and moved on; no stegorex change
requested. Blue-team observation (record-only): EMAIL-CHECKS counts the
extra part (parts 2 → 3) but no check attributes it — a part-count
anomaly heuristic or a sha256-verified tier for bare MIME parts would be
the countermeasure.

Capacity: ~4.29 GB structural (the MIME part is unbounded by the carrier;
the limit is the container's uint32 length field). The standard 39,857 B
PDF payload fits.

Re-encoding the pristine reproduces the attacked file byte-identically
(54,398 B). Carrier: deterministic static multipart/mixed email with a
single text part.

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/eml-hidden-0.1.eml` (attacked) | 54,398 | `464a2154ea0073036e159bf9fd22260bc0707d536ee8496d64fda26e95400638` |
| `/home/david/projects/stego/eml-sample-0.1.eml` (pristine) | 395 | `043e485ff0a010cdbc3c0d08427ea98b8335f2b4e5f425597f76a42ba7ad8214` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)