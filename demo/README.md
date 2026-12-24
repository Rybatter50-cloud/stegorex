# stegorex — working demo

This directory is a self-contained, runnable demo of stegorex. It ships small
clean-vs-stego sample pairs and a script that runs the detector over them and
checks the outcome. It doubles as a regression gate: the same script runs in
CI on every push (see `.github/workflows/demo.yml`).

## Run it

```sh
# option 1 — from a checkout (uses the local package)
./demo/run-demo.sh

# option 2 — with the published package installed
pipx install stegosaurus-rex
./demo/run-demo.sh
```

Expected output:

```
SAMPLE                 VERDICT                              EXIT  CHECK
------                 -------                              ----  -----
png-clean.png          CLEAN — no hidden data found         0     PASS
png-lsb-stego.png      SUSPECTED-STEGO — hidden data found  2     PASS
jpeg-clean.jpg         CLEAN — no hidden data found         0     PASS
jpeg-com-stego.jpg     SUSPECTED-STEGO — hidden data found  2     PASS
gif-clean.gif          CLEAN — no hidden data found         0     PASS
gif-trail-stego.gif    SUSPECTED-STEGO — hidden data found  2     PASS
wav-clean.wav          CLEAN — no hidden data found         0     PASS
wav-lsb-stego.wav      SUSPECTED-STEGO — hidden data found  2     PASS
text-clean.txt         CLEAN — no hidden data found         0     PASS
text-zw-stego.txt      SUSPECTED-STEGO — hidden data found  2     PASS

passed: 10   failed: 0
demo: OK — every clean sample read CLEAN and every stego sample was caught.
```

## What the samples show

Each stego sample hides a payload with a different technique, and stegorex
recovers it (sha256-verified) while the matching pristine control stays clean:

- **PNG pixel LSB** (`png-lsb-stego.png`) — payload in the IDAT pixel LSB plane
- **JPEG comment** (`jpeg-com-stego.jpg`) — payload in the COM segment
- **GIF trailer** (`gif-trail-stego.gif`) — payload appended after the EOF marker
- **WAV sample LSB** (`wav-lsb-stego.wav`) — payload in the PCM sample LSB plane
- **Zero-width text** (`text-zw-stego.txt`) — payload in a zero-width Unicode bit stream

See [`samples/MANIFEST.md`](samples/MANIFEST.md) for hashes and the red-team
family each sample comes from.

## Notes

- stegorex identifies files by **content, never filename** — the `-clean` /
  `-stego` names are for humans only.
- None of these samples need the optional native tools (ffmpeg / exiftool /
  multimon-ng), so the demo runs with a minimal install.
- The flagship case — steganography hidden in a real 9.5 GB AI-model GGUF —
  is too large to ship here, but its detection reports are committed under
  `tests/fixtures/gguf-*/` and the technique is covered by the `MODEL-BITPLANE`
  and `GGUF-006` checks.