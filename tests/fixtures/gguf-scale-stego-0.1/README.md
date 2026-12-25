# GGUF scale-stego fixture family — 0.1

> **1.4.1 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Second fixture family after `../gguf-stego-0.1/` (F32 LSB channel). Hides a
payload in the **f16 quantization-scale LSBs** of Q8_0-family type-8 blocks
(1 bit per 32-element block; type-8 tensors in offset order, MSB-first,
container at bit 0). Evades `GGUF-003` grid checks by construction — the
dequant grid is defined by the scale, so weights stay exactly on-grid.
See `ai-file-scan-plan.md` Appendix A.1 (prototype record, 2026-12-22).

## Files (out-of-repo by hash, like the 0.1 pair)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/Ornith-1.5-9B-uncensored.Q8_0.scalesteg.gguf` | 9,527,501,984 | `89b655dc7afdfcd38eb3574695443674e270fd77cfd6f062d9c6850043544fcc` |
| `/home/david/projects/stego/Ornith-1.5-9B-uncensored.Q8_0.gguf.orig` (pristine base) | 9,527,501,984 | `237001ae814c9cde55d73fb25d69523bb58827bd02e7bc0c3a2d856fad17e233` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`).

## Regenerate

```
python3 /home/david/projects/stego/tools/gguf_scale_stego.py verify <file>   # layout proof
python3 /home/david/projects/stego/tools/gguf_scale_stego.py encode <orig> <out> <payload>
python3 /home/david/projects/stego/tools/gguf_scale_stego.py decode <file> <out>
```

## Verification summary (2026-12-22)

- round trip byte-identical; 159,512 changed bytes, all single scale-LSB
  flips at expected positions (cmp-based full-file scope check);
- stegorex default run (pre-rev 3.3): 13 findings vs 14 for `.orig`, zero
  new — battery-silent on the stego; the one lost finding is an incidental
  carve FP extinguished by a payload-bit flip over its PCAPNG magic
  collision (offset 20,774,334);
- scale-LSB bitplane carve recovers the container (magic at byte 0, valid
  length + sha256, `%PDF` header);
- **rev 3.3 — DETECTED:** `MODEL-BITPLANE` (plan §3.2) carves the scale-bit
  stream and reports 2 findings — sha256-verified STGS container at
  `scale:output.weight@bit0` (payload sha256 matches the red registry) and
  `%PDF` magic at `@bit352`; the carved payload is recursed. Pristine stays
  silent (0 bitplane findings). See `stegorex-scalesteg-rev33.json`;
- ollama 0.40.21 CPU-only: loads and generates coherently.

`stegorex-scalesteg.json` / `.log` are the original (battery-silent) stegorex
run; `stegorex-scalesteg-rev33.json` is the rev 3.3 run with the
`MODEL-BITPLANE` detection.

## Verdict note (rev 3.4)

All rev 3.3 runs report `ERROR-INCOMPLETE` (exit 4) — by design, not a
detection failure. The sole mandatory-gap class is `AI-IMAGE-PROBE`
`unavailable` ×4 on four carved JPEG magic-collision blobs in the
quantized weights (carve offsets 44,310,457 / 147,511,946 / 174,448,600 /
267,193,862; sha256 `742c2d17…`, `793d2f9c…`, `4e1694c7…`, `bda470dc…`;
byte-identical across runs — the scale payload span 10,968,224..21,821,296
does not intersect the carve windows). They carry no decodable frame
structure, so the mandatory probe records an honest gap. See the §8 M1
sign-off note in `ai-file-scan-plan.md` (rev 3.4); the §3.2
carve-adjudication item is the planned remedy.