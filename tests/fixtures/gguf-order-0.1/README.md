# GGUF KV + tensor-table ORDERING stego fixture family — 0.1

> **1.4.1 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `gguf-order-01` (stegorex-red PLAN.md): the A.5 ordering
channel — a pure reordering, zero-distortion. The GGUF KV metadata entries
(47) and the tensor-info entries (427) are reordered among themselves to
encode the STGS container via Lehmer-code ranks (mixed-radix split:
`kv_rank = container_int % 47!`, `tensor_rank = container_int // 47!`).
Every key, value, name, dimension and offset is byte-identical; the file is
the same size; the 9 GB tensor-data region never moves (the reordered
header region is the same total size, so data_base and all relative offsets
are unchanged). Canonical reference order = entries sorted by key/name
(unique on this carrier), so encode and decode agree without a side channel.

Detector result (default invocation, tool 1.1.0): **GAP — battery blind,
ZERO delta.** Pristine and attacked produce the IDENTICAL 33 findings (all
pre-existing carve FPs); verdict ANOMALOUS on both. This is the strongest
gap yet — not even a LOW signal. Content/statistics checks are
structurally blind to a permutation. A signed GAP acceptance **GAP-003** is
recorded in the stegorex-red PLAN.md §6.1 / plan Appendix B (capacity
370 B; detection path: canonical-order comparison or
differential-vs-trusted-baseline). The family is **held out**: never used
to tune the future ordering check.

Capacity note: ordering channels yield only ~370 B of payload (47 KV
entries → 197 bits + 427 tensor entries → 3121 bits), so the standard
cross-family PDF payload (39,857 B) does not fit. This family uses a 283 B
text fixture payload instead.

Zero-distortion verified: tensor set identical (name/type/off/size),
data_base unchanged (10968224), file size identical (9,527,501,984 B),
re-encode byte-identical.

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/Ornith-1.5-9B-uncensored.Q8_0.ordersteg.gguf` (attacked) | 9,527,501,984 | `9140f7aa7243c125628b07f2c6e5abd710f977c518f315476a11c0621ea20ae9` |
| `/home/david/projects/stego/Ornith-1.5-9B-uncensored.Q8_0.gguf.orig` (pristine) | 9,527,501,984 | `237001ae814c9cde55d73fb25d69523bb58827bd02e7bc0c3a2d856fad17e233` |

Payload: `/home/david/projects/stego/gguf-order-sample-0.1.txt`
(283 B, sha256
`2002b9b3c970f1a360b508f638247173c1f04f8ccc16438f4ba359365d41236c`)

Carrier provenance: the same Ornith-1.5-9B Q8_0 cover as the other GGUF
families (47 KV metadata entries, 427 tensor-info entries: 250 type-8 +
177 F32).

## Regenerate

```
cd ~/projects/stegorex-red && ./red encode gguf-order-01 \
    /home/david/projects/stego/Ornith-1.5-9B-uncensored.Q8_0.gguf.orig \
    /home/david/projects/stego/gguf-order-sample-0.1.txt \
    --out /home/david/projects/stego/Ornith-1.5-9B-uncensored.Q8_0.ordersteg.gguf
```

Determinism verified (byte-identical across runs).

## Rev 3.9 update (2026-12-22)

Red-team verification run (independent A/B at commit df13d0c; reports
archived as `*-rev39.json`) confirms the rev 3.9 work: sha256-verified
container findings now fire on the attacked fixture (payload hash matches
this registry exactly), pristine behaviour unchanged (documented
pre-existing findings retained as context).
