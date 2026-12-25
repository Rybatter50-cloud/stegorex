# MP4 SEI user-data stego fixture family — 0.1

> **1.4.1 snapshot:** the current expected report is the `stegorex-*.json` snapshot in this directory (see `docs/fixture-index.md`). The detector-result narrative below records the original 0.1 red-team acceptance run and may refer to the tool version at that time.

Red-team family `mp4-sei-01` (plan Appendix B / stegorex-red PLAN.md): the
suspect-1 SEI marker channel reproduced — an H.264 SEI NAL with
payloadType 5 (user_data_unregistered) inserted into the first sync sample,
wrapped in a suspect-1-style 37-byte marker envelope (UUID-shaped namespace
`5354474f-5245-582d-5245-442d3031bd01` + serial) and carrying an STGS
container (magic/length/sha256) with the standard test payload.

Detector result (default invocation, tool 1.1.0): **DETECTED** —
`H264-SEI-008` (HIGH) flags the user_data payload as a high-entropy
embedded blob; verdict SUSPECTED-STEGO; the payload is carved and
PDF-identified. `H264-SEI-005` (INFO) notes the marker is a one-off in a
400-picture stream — the attacker's per-keyframe cadence is the known
evasion surface (v2 upgrade). The pristine carrier stays BENIGN-MARKERS
(its own x264 encoder-signature SEI is pre-existing and unchanged).

## Files (out-of-repo by hash)

| file | bytes | sha256 |
|---|---|---|
| `/home/david/projects/stego/mp4-sample3-0.1.mp4` (attacked) | 614,926 | `4d15fa59c844fa31ff4964fb2e1269afc2f86b10729d46be0444e47a40c40986` |
| `/home/david/projects/stego/mp4-sample3-0.1.mp4.orig` (pristine) | 574,823 | `5e66e01296a4984841baaf0b9542aed07a5d5eb84958135a8d612b9ff1ec9419` |

Payload: `/home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf`
(39,857 B, sha256 `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed`)
— the same payload as the GGUF fixture families, for cross-carrier continuity.

Carrier provenance: `stegosaurus-depricated-use-stegosaurus-rex/videostego/mp4/sample_3.mp4`
(H.264 High, 400 samples, single chunk; already carries a genuine x264
encoder-signature SEI — a natural negative control inside the attacked file).

## Regenerate

```
cd ~/projects/stegorex-red && ./red encode mp4-sei-01 \
    /home/david/projects/stego/mp4-sample3-0.1.mp4.orig \
    /home/david/projects/stego/shortwave-radio-stations-targeting-north-america.pdf \
    --out /home/david/projects/stego/mp4-sample3-0.1.mp4
```

Determinism verified: two encodes are byte-identical. External validation:
`ffmpeg -v error -i attacked.mp4 -f null -` exits clean; `mp4ff-nallister
-sei 1` shows the 40,099 B SEI ahead of the keyframe IDR.
