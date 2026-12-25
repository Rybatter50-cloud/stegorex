# Red-team fixture index

**Snapshot tool version:** `1.4.1`  
**Generated:** 2026-12-25 (from the default-invocation snapshot reports in `tests/fixtures/`)

The red-team carrier binaries live outside the repository at `/home/david/projects/stego` (override with `STEGOREX_FIXTURE_DIR`). Each family directory keeps the expected report snapshot (`stegorex-modified.json` / `stegorex-orig.json`, or `stegorex-scalesteg.json`); older `-revNN.json` snapshots and `.log` text dumps were removed in the 1.4.1 regeneration.

Replay the gated regression test against the corpus with:

```sh
python3 -m pytest tests -q -m corpus
```

Without the corpus the test is deselected by default; `test_manifest_reports_match_current_tool_version` still gates the snapshots.

## Families

| Family | Role | Carrier | Bytes | SHA-256 | Expected verdict | Findings | Report |
|---|---|---|---:|---|---|---:|---|
| 7z-trail-0.1 | attacked | `7z-trail-0.1.7z` | 40,078 | `8052a97dc471df3bdb8a39dd034fec53489b3d13a7617658e2239d8753dc5703` | SUSPECTED-STEGO | 4 | `stegorex-modified.json` |
| 7z-trail-0.1 | pristine | `7z-sample-0.1.7z` | 177 | `5773fa2b1523394174c85d5405832d483d7720d94024121214979feff12bfe72` | CLEAN | 0 | `stegorex-orig.json` |
| elf-trail-0.1 | attacked | `elf-trail-0.1` | 55,685 | `0696bec1b4e631506f71ce487748eadbbf4c5e3c82cdbcb7d1d04c40eb4109f8` | SUSPECTED-STEGO | 5 | `stegorex-modified.json` |
| elf-trail-0.1 | pristine | `elf-sample-0.1` | 15,784 | `5f41e8c3df17bffafd926016a9a52d0142cdadff16792b94619090856788b816` | CLEAN | 1 | `stegorex-orig.json` |
| email-hidden-0.1 | attacked | `eml-hidden-0.1.eml` | 54,398 | `464a2154ea0073036e159bf9fd22260bc0707d536ee8496d64fda26e95400638` | SUSPECTED-STEGO | 3 | `stegorex-modified.json` |
| email-hidden-0.1 | pristine | `eml-sample-0.1.eml` | 395 | `043e485ff0a010cdbc3c0d08427ea98b8335f2b4e5f425597f76a42ba7ad8214` | CLEAN | 0 | `stegorex-orig.json` |
| flac-lsb-0.1 | attacked | `flac-lsb-0.1.flac` | 589,094 | `cbab270943cfec4c869528d7a7d78b1a291a89099eb2b441774e6f8e5c71d273` | SUSPECTED-STEGO | 1 | `stegorex-modified.json` |
| flac-lsb-0.1 | pristine | `flac-sample-0.1.flac` | 589,049 | `a292963e103b6d974061560f87eeeb81389a118ecac3907654ece06e4a2cc23f` | CLEAN | 0 | `stegorex-orig.json` |
| gguf-order-0.1 | attacked | `Ornith-1.5-9B-uncensored.Q8_0.ordersteg.gguf` | 9,527,501,984 | `9140f7aa7243c125628b07f2c6e5abd710f977c518f315476a11c0621ea20ae9` | SUSPECTED-STEGO | 37 | `stegorex-modified.json` |
| gguf-order-0.1 | pristine | `Ornith-1.5-9B-uncensored.Q8_0.gguf.orig` | 9,527,501,984 | `237001ae814c9cde55d73fb25d69523bb58827bd02e7bc0c3a2d856fad17e233` | ANOMALOUS † | 35 | `stegorex-orig.json` |
| gguf-qim-0.1 | attacked | `Ornith-1.5-9B-uncensored.Q8_0.qimsteg.gguf` | 9,527,501,984 | `cd4c0b32f6cb5495d8a96c2ef0b7f45ec442de4354d82e63b9370b74ff129e00` | ANOMALOUS | 35 | `stegorex-modified.json` |
| gguf-qim-0.1 | pristine | `Ornith-1.5-9B-uncensored.Q8_0.gguf.orig` | 9,527,501,984 | `237001ae814c9cde55d73fb25d69523bb58827bd02e7bc0c3a2d856fad17e233` | ANOMALOUS † | 35 | `stegorex-orig.json` |
| gguf-scale-stego-0.1 | attacked | `Ornith-1.5-9B-uncensored.Q8_0.scalesteg.gguf` | 9,527,501,984 | `89b655dc7afdfcd38eb3574695443674e270fd77cfd6f062d9c6850043544fcc` | SUSPECTED-STEGO | 46 | `stegorex-scalesteg.json` |
| gguf-scale-stego-0.1 | pristine | `Ornith-1.5-9B-uncensored.Q8_0.gguf.orig` | 9,527,501,984 | `237001ae814c9cde55d73fb25d69523bb58827bd02e7bc0c3a2d856fad17e233` | ANOMALOUS † | 35 | `stegorex-orig.json` |
| gguf-stego-0.1 | attacked | `Ornith-1.5-9B-uncensored.Q8_0.gguf` | 9,527,501,984 | `7b6d478f492079a0ae6f1664448b180e65afdb8cfb693201b1af917f88f3c905` | SUSPECTED-STEGO | 49 | `stegorex-modified.json` |
| gguf-stego-0.1 | pristine | `Ornith-1.5-9B-uncensored.Q8_0.gguf.orig` | 9,527,501,984 | `237001ae814c9cde55d73fb25d69523bb58827bd02e7bc0c3a2d856fad17e233` | ANOMALOUS † | 35 | `stegorex-orig.json` |
| gif-trail-0.1 | attacked | `gif-trail-0.1.gif` | 41,471 | `9cbeaa594983371b6fa85d5481d83042122cee462a42fe19a1f526b40216a663` | SUSPECTED-STEGO | 3 | `stegorex-modified.json` |
| gif-trail-0.1 | pristine | `gif-sample-0.1.gif` | 1,570 | `e1cfc9806f2fa458b6ecf230ebb3304c95fcdcd96d5f3dd87bbc2ceb5fef4fb5` | CLEAN | 0 | `stegorex-orig.json` |
| gzip-trail-0.1 | attacked | `cheese-gz-tail-0.1.gz` | 189,130 | `bdaa3b919f028e61ef184d55ab9aef74d4f7f15c6479d97445b986e43a6a9426` | SUSPECTED-STEGO | 7 | `stegorex-modified.json` |
| gzip-trail-0.1 | pristine | `cheese-gz-0.1.gz` | 149,229 | `0bc6a51978db5573129da9f55a0ec14fc32c0979d4bcdde6fa1a9145cffba54c` | ANOMALOUS † | 1 | `stegorex-orig.json` |
| jpeg-com-0.1 | attacked | `jpeg-com-0.1.jpg` | 40,916 | `31714e48f0914cba26a501dab52a5b5afe4ab1301bf4d7ac381c9cb13bf60901` | SUSPECTED-STEGO | 4 | `stegorex-modified.json` |
| jpeg-com-0.1 | pristine | `jpeg-sample-0.1.jpg` | 1,011 | `2e2e1f3ccfa18a43fa9a5ae96d6b041e1da1b2b6035c365693e01a2a6e95ca80` | CLEAN | 0 | `stegorex-orig.json` |
| latent-trail-0.1 | attacked | `npy-trail-0.1.npy` | 56,413 | `f61ab2c75addb22977fd36539d466661f99cd38f428eb0c2cdba91759307eeef` | SUSPECTED-STEGO | 4 | `stegorex-modified.json` |
| latent-trail-0.1 | pristine | `npy-sample-0.1.npy` | 16,512 | `a44e7947b6551f1e1baac41ca74c8957211c2018c2ef39c7dc6040efe3c16c8b` | ANOMALOUS † | 1 | `stegorex-orig.json` |
| mkv-trail-0.1 | attacked | `mkv-trail-0.1.mkv` | 45,623 | `2b5b06d5f65fc28ffc5fffb16cac04bbee95c3a4b872b11cdb89d0dc4d98fa8e` | SUSPECTED-STEGO | 3 | `stegorex-modified.json` |
| mkv-trail-0.1 | pristine | `mkv-sample-0.1.mkv` | 5,722 | `8313ac99a22e6f4f2843eeb9479a3dcacc39c3ac5fcf11d27c819d2c0139878d` | CLEAN | 0 | `stegorex-orig.json` |
| mp4-sei-0.1 | attacked | `mp4-sample3-0.1.mp4` | 614,926 | `4d15fa59c844fa31ff4964fb2e1269afc2f86b10729d46be0444e47a40c40986` | SUSPECTED-STEGO | 6 | `stegorex-modified.json` |
| mp4-sei-0.1 | pristine | `mp4-sample3-0.1.mp4.orig` | 574,823 | `5e66e01296a4984841baaf0b9542aed07a5d5eb84958135a8d612b9ff1ec9419` | BENIGN-MARKERS † | 3 | `stegorex-orig.json` |
| mp4-zip-polyglot-0.1 | attacked | `mp4-sample3-polyglot-0.1.mp4` | 612,191 | `81750d7a6e654ed5913df44377daef4416243135aa758f16b9adda94011879ef` | SUSPECTED-STEGO | 9 | `stegorex-modified.json` |
| mp4-zip-polyglot-0.1 | pristine | `mp4-sample3-0.1.mp4.orig` | 574,823 | `5e66e01296a4984841baaf0b9542aed07a5d5eb84958135a8d612b9ff1ec9419` | BENIGN-MARKERS † | 3 | `stegorex-orig.json` |
| onnx-trail-0.1 | attacked | `onnx-trail-0.1.onnx` | 39,917 | `d557895609ec084f15bee1344be77714a9feae86e195a5eb0f8681fd47ecf479` | SUSPECTED-STEGO | 4 | `stegorex-modified.json` |
| onnx-trail-0.1 | pristine | `onnx-sample-0.1.onnx` | 16 | `c522dc641bdfa86c6bece9e3b436a5054649f6d30bcc3ae5de85dc87e0edf688` | CLEAN | 0 | `stegorex-orig.json` |
| ooxml-customxml-0.1 | attacked | `xlsx-customxml-0.1.xlsx` | 40,401 | `9dd931fdf5028902180dbe040d2da4eb32cabe0193bf9090b522d6d55d9b4600` | SUSPECTED-STEGO | 7 | `stegorex-modified.json` |
| ooxml-customxml-0.1 | pristine | `xlsx-sample-0.1.xlsx` | 1,553 | `1ff5ca070f09512c6afc520e03599cda2fa52bfc748898b31a8b478ecc1bf91c` | CLEAN | 0 | `stegorex-orig.json` |
| pcap-comment-0.1 | attacked | `pcap-comment-0.1.pcapng` | 53,568 | `a915481b24f60828dcd69166f79f48051f3e5e499f26264036a7ec50c46343e4` | SUSPECTED-STEGO | 8 | `stegorex-modified.json` |
| pcap-comment-0.1 | pristine | `pcap-sample-0.1.pcapng` | 360 | `33b52bf1a80d81c909a4097146b98b9fcb4508b5f435f6bf6a78b52170520f7f` | CLEAN | 0 | `stegorex-orig.json` |
| pdf-incr-0.1 | attacked | `videostego-doc-0.1.pdf` | 654,300 | `66f6224c2e22f525813bf29cee14ca968fccbe32ae3c78e8bb17b6685d887706` | SUSPECTED-STEGO | 5 | `stegorex-modified.json` |
| pdf-incr-0.1 | pristine | `videostego-doc-0.1.pdf.orig` | 614,155 | `f9b334d793ea17fe40cfe420dd58693122edae103d3f33b34fe8b33124895f92` | ANOMALOUS † | 1 | `stegorex-orig.json` |
| pe-trail-0.1 | attacked | `pe-trail-0.1.exe` | 40,925 | `6b299ea1ff5ee8af4a0ebb2dfcfcc01871480e7ddbcb5c15496b4c7c2553051e` | SUSPECTED-STEGO | 4 | `stegorex-modified.json` |
| pe-trail-0.1 | pristine | `pe-sample-0.1.exe` | 1,024 | `1001c9264ae4376c7b1bbea2758f5c3c6b69c6daacda5b1951f743892f052df3` | CLEAN | 0 | `stegorex-orig.json` |
| pickle-trail-0.1 | attacked | `pickle-trail-0.1.pkl` | 39,967 | `587d6202315c68836388a07aebcaf0cbf22252620c264154cc9c6583670b9e16` | SUSPECTED-STEGO | 3 | `stegorex-modified.json` |
| pickle-trail-0.1 | pristine | `pickle-sample-0.1.pkl` | 66 | `cc8a7d6baf405846af7f447c63219737d3f2e2410cd3fe7bd4b9a662cd0d897a` | CLEAN | 0 | `stegorex-orig.json` |
| png-deflate-tail-0.1 | attacked | `cheese-tail-0.1.png` | 189,083 | `5e94a902e4b875c59fb7048e68ec70750ef7877ebdabbe4364c5cc71469e3e4b` | SUSPECTED-STEGO | 3 | `stegorex-modified.json` |
| png-deflate-tail-0.1 | pristine | `cheese-0.1.png.orig` | 149,182 | `edcb8ecd686c7ffd0f267a0a061764012bd7f6ec824e65907ca6a1efff5e0369` | CLEAN | 0 | `stegorex-orig.json` |
| png-lsb-0.1 | attacked | `cheese-lsb-0.1.png` | 185,003 | `917432e72b77329e7af4996c7a338b29affd41ed13fd6e9694c57f696124c1d7` | SUSPECTED-STEGO | 7 | `stegorex-modified.json` |
| png-lsb-0.1 | pristine | `cheese-0.1.png.orig` | 149,182 | `edcb8ecd686c7ffd0f267a0a061764012bd7f6ec824e65907ca6a1efff5e0369` | CLEAN | 0 | `stegorex-orig.json` |
| png-meta-0.1 | attacked | `cheese-meta-0.1.png` | 186,302 | `ddbbbb49aaf78a60011439e56ed28482ef6aed576b4e43fd662d50c14cab9dd8` | SUSPECTED-STEGO | 3 | `stegorex-modified.json` |
| png-meta-0.1 | pristine | `cheese-0.1.png.orig` | 149,182 | `edcb8ecd686c7ffd0f267a0a061764012bd7f6ec824e65907ca6a1efff5e0369` | CLEAN | 0 | `stegorex-orig.json` |
| safetensors-trail-0.1 | attacked | `safetensors-trail-0.1.safetensors` | 56,360 | `a97b9e53107543859679b056ffef9cee4e440567daad0e0ccf4724f6c44e2f52` | SUSPECTED-STEGO | 4 | `stegorex-modified.json` |
| safetensors-trail-0.1 | pristine | `safetensors-sample-0.1.safetensors` | 16,459 | `c7726f11701db4ee42b10a43eb9338b5805a8e9ea5ded7511ca8d1ef37c4305c` | ANOMALOUS † | 1 | `stegorex-orig.json` |
| svg-datauri-0.1 | attacked | `svg-datauri-0.1.svg` | 53,555 | `937142f6e1b67a86edb34bb176940f21f14466d5e47fc44d286be27988a9a494` | SUSPECTED-STEGO | 6 | `stegorex-modified.json` |
| svg-datauri-0.1 | pristine | `svg-sample-0.1.svg` | 271 | `785d768216ab562ccdbb8c1a2a7c76f7c2258a2d858fc1803d8586ef79ad9343` | CLEAN | 0 | `stegorex-orig.json` |
| tar-trail-0.1 | attacked | `cheese-tar-tail-0.1.tar` | 193,501 | `fe4f016b9052fcd59d26f751b08011e65e54801e0c0f61e4d6acd59d80398652` | SUSPECTED-STEGO | 5 | `stegorex-modified.json` |
| tar-trail-0.1 | pristine | `cheese-tar-0.1.tar` | 153,600 | `b5263b70eb70c2113866a3e37f87177fa85ca2396a6a0cd3acf2a31b08f28c1e` | ANOMALOUS † | 2 | `stegorex-orig.json` |
| text-zw-0.1 | attacked | `text-zw-0.1.txt` | 50,513 | `7da501df1114a23e511bff0576eb42a21b906c4c80796d0157c1d4692c6ada2c` | SUSPECTED-STEGO | 1 | `stegorex-modified.json` |
| text-zw-0.1 | pristine | `text-sample-0.1.txt` | 209 | `c6a70e9b8449f0600ae622cc2a63d15a12d2c76a067fbbbc2de041b72cb16130` | CLEAN | 0 | `stegorex-orig.json` |
| wav-lsb-0.1 | attacked | `ori-2-0.1.wav` | 97,234 | `bbe8a283fed692f7870bfdfa504d8bccbadaeea640f7ca78d9285890a3331a2d` | SUSPECTED-STEGO | 1 | `stegorex-modified.json` |
| wav-lsb-0.1 | pristine | `ori-2-0.1.wav.orig` | 97,234 | `e4f0ca1c5013e9ca65abd4da985f7b063bcf3ef7eaa92d18e790431c50b95a52` | CLEAN | 0 | `stegorex-orig.json` |
| zip-comment-0.1 | attacked | `a20e-originals-0.1.zip` | 9,643,407 | `c1073c3ba42bb9e3bd43ef214493a8d61fe005295ab43bc6c0834535b2459179` | SUSPECTED-STEGO | 26 | `stegorex-modified.json` |
| zip-comment-0.1 | pristine | `a20e-originals-0.1.zip.orig` | 9,603,506 | `2e8fab5e6c9d317b1d8011daa3173526cbc0f3c636cf4785ae821411d63ddbcc` | SUSPECTED-STEGO † | 22 | `stegorex-orig.json` |

† Known noisy pristine baseline: the carrier is unmodified, but pre-existing carve/statistical findings keep the verdict non-CLEAN. See the README "Known limits / calibration notes" section.

### Known noisy pristine baselines

| Family | Carrier | Verdict | Findings |
|---|---|---|---:|
| gguf-order-0.1 | `Ornith-1.5-9B-uncensored.Q8_0.gguf.orig` | ANOMALOUS | 35 |
| gguf-qim-0.1 | `Ornith-1.5-9B-uncensored.Q8_0.gguf.orig` | ANOMALOUS | 35 |
| gguf-scale-stego-0.1 | `Ornith-1.5-9B-uncensored.Q8_0.gguf.orig` | ANOMALOUS | 35 |
| gguf-stego-0.1 | `Ornith-1.5-9B-uncensored.Q8_0.gguf.orig` | ANOMALOUS | 35 |
| gzip-trail-0.1 | `cheese-gz-0.1.gz` | ANOMALOUS | 1 |
| latent-trail-0.1 | `npy-sample-0.1.npy` | ANOMALOUS | 1 |
| mp4-sei-0.1 | `mp4-sample3-0.1.mp4.orig` | BENIGN-MARKERS | 3 |
| mp4-zip-polyglot-0.1 | `mp4-sample3-0.1.mp4.orig` | BENIGN-MARKERS | 3 |
| pdf-incr-0.1 | `videostego-doc-0.1.pdf.orig` | ANOMALOUS | 1 |
| safetensors-trail-0.1 | `safetensors-sample-0.1.safetensors` | ANOMALOUS | 1 |
| tar-trail-0.1 | `cheese-tar-0.1.tar` | ANOMALOUS | 2 |
| zip-comment-0.1 | `a20e-originals-0.1.zip.orig` | SUSPECTED-STEGO | 22 |

## Notes

- `gguf-qim-0.1` is the intentional evadability showcase **GAP-005**: the attacked carrier is expected to produce the same result as the pristine cover (`ANOMALOUS`, no verified payload). It is not a detection family and is not tuned on.
- All other attacked carriers are expected at `SUSPECTED-STEGO` with the verified STGS payload `f3dd328b44878c637bd3e403c011a4acf65f077c70d937ff8e67f38c096278ed` where the channel carries the standard container; channels whose payload is not a sha256-verified STGS container have an empty `payload_sha256` set in the snapshot.
- The snapshot comparison in `tests/test_fixtures_regression.py` checks verdict, exit code, rule-ID set and `payload_sha256` set per carrier.
