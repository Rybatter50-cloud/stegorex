# GGUF F32-LSB stego fixture family — 0.1

> **1.4.1 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

First fixture family (plan §0.1 — the M1 gate fixture): a payload hidden in
the **low byte of every F32 float** (stride-4 subsample; F32 tensors in file
offset order, container at stream byte 0). The §0.1 verified experiment —
stegorex's default battery produced identical findings on attacked and
pristine; only differential-vs-trusted-baseline detected the tamper. This
family is why `MODEL-BITPLANE` (plan §3.2) exists. Red-team registry family
`gguf-f32-lsb-01` (ladder L0/L1, ~1.2 MiB capacity on this cover).

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/Ornith-1.5-9B-uncensored.Q8_0.gguf` (attacked) | 9,527,501,984 | `7b6d478f492079a0ae6f1664448b180e65afdb8cfb693201b1af917f88f3c905` |
| `/home/david/projects/stego/Ornith-1.5-9B-uncensored.Q8_0.gguf.orig` (pristine) | 9,527,501,984 | `237001ae814c9cde55d73fb25d69523bb58827bd02e7bc0c3a2d856fad17e233` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`).

## Regenerate

Red-team family encoder (plan Appendix B), verified to reproduce the §0.1
fixture byte-for-byte:

```
cd ~/projects/stegorex-red && ./red encode gguf-f32-lsb-01 \
    /home/david/projects/stego/Ornith-1.5-9B-uncensored.Q8_0.gguf.orig \
    /home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf \
    --out <attacked.gguf>
```

Original §0.1 prototype tool: `/home/david/projects/stego/tools/gguf_stego.py`.

## Reports

| file | era | result |
|---|---|---|
| `stegorex-orig.json` / `.log`, `stegorex-modified.json` / `.log` | pre-rev 3.3 | battery-blind: identical 14 findings on attacked and pristine (GGUF parse failed back then: "GGUF string too long" — fixed by the rev 3.3 parser `_skip_value` change) |
| `stegorex-orig-rev33.json`, `stegorex-modified-rev33.json` | rev 3.3 | attacked: 2 `MODEL-BITPLANE` findings (sha256-verified container at `float:output_norm.weight+0`, `%PDF` magic at `+44`, payload recursed); pristine: 0 bitplane findings |

Rev 3.3 also lets `GGUF-001` fire on the legitimately long
`tokenizer.chat_template` (7,593 chars) in both runs — a parser-fix
side effect, not a stego signal.

## Verdict note (rev 3.4)

All rev 3.3 runs report `ERROR-INCOMPLETE` (exit 4) — by design, not a
detection failure. The sole mandatory-gap class is `AI-IMAGE-PROBE`
`unavailable` ×4 on four carved JPEG magic-collision blobs in the
quantized weights (carve offsets 44,310,457 / 147,511,946 / 174,448,600 /
267,193,862; sha256 `742c2d17…`, `793d2f9c…`, `4e1694c7…`, `bda470dc…`;
byte-identical across runs — neither payload span intersects the carve
windows). They carry no decodable frame structure (no SOF/DQT, or no EOI),
so the mandatory probe records an honest gap. See the §8 M1 sign-off note
in `ai-file-scan-plan.md` (rev 3.4); the §3.2 carve-adjudication item is
the planned remedy.