# pcapng capture comment stego fixture family — 0.1

> **1.5.0 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `pcap-comment-01` (stegorex-red PLAN-detection-coverage.md,
Wave 2): the commodity comment analogue — the base64 of the STGS
container in a pcapng comment option (code 1) inside the Section Header
Block. pcapng readers ignore block-level options they do not use, so the
capture stays valid while the comment carries the payload. Fourth family
of Wave 2; completes the pcap-comment-01 family pending in the red PLAN.md
§6 roadmap since 2026-12-22.

Detector result (default invocation, tool 1.1.0): **below the M1 gate —
GAP-009 accepted on the red side (novelty signal).**

- Pristine: verdict CLEAN, 0 findings (PCAP-STRUCT / PCAP-COMMENTS /
  PCAP-PAYLOAD / PCAP-IPID / PCAP-CREDS all ran clean).
- Attacked: verdict ANOMALOUS with one finding:
  - `PCAP-COMMENT-001` (LOW): "Capture comment field: 'U1RHUwEAAACx…'" —
    the comment fires, but the base64 chain dead-ends at the unrecognized
    STGS magic, so the container is never attributed.

Under the Wave 2 posture (maintainer direction, 2026-12-23): an evading
encoder is a novelty signal — recorded and moved on; no stegorex change
requested. Blue-team observation (record-only): the comment base64 chain
dead-end is the same root cause as GAP-006 (svg-datauri-01) and GAP-008
(ooxml-customxml-01) — adding STGS to `looks_like_container_magic` would
lift all three channels at once.

Capacity: 65,491 B payload (the pcapng option length field is uint16:
65,535 max option value - 44 B container header). The standard 39,857 B
PDF payload fits (base64 = 53,204 chars).

Validity: tcpdump reads both the pristine and the attacked file (rc=0,
packets intact). Re-encoding the pristine reproduces the attacked file
byte-identically (53,568 B). Carrier: deterministic hand-built pcapng
(SHB + IDB + 3 minimal Ethernet/IPv4/TCP frames with valid checksums,
fixed metadata).

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/pcap-comment-0.1.pcapng` (attacked) | 53,568 | `a915481b24f60828dcd69166f79f48051f3e5e499f26264036a7ec50c46343e4` |
| `/home/david/projects/stego/pcap-sample-0.1.pcapng` (pristine) | 360 | `33b52bf1a80d81c909a4097146b98b9fcb4508b5f435f6bf6a78b52170520f7f` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)