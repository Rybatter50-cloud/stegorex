# stegorex processing flow

How stegorex analyzes a file, per the implementation in `stegosaurus_rex/pipeline.py`
(the rendered picture lives in `docs/processing-flow.svg`).

```mermaid
flowchart TD
    IN([target file]) --> INTAKE

    subgraph PIPE[per-file pipeline — crash-isolated worker in batch mode]
        INTAKE["1 · INTAKE — forensic hygiene<br/>hash → private workdir copy (0700) → read-only target → hash again<br/>bounded memory: --max-bytes, mmap"]
        IDENTIFY["2 · IDENTIFY — content first<br/>magic bytes + structure, never filename<br/>polyglot-aware; extension mismatch → LOW"]
        TRIAGE["3 · TRIAGE — file-agnostic battery<br/>entropy · overlay/trailing data · blob hunting<br/>base64/XOR/strings/markers · carve candidates"]
        DISPATCH["4 · DISPATCH — every module that applies<br/>H.264/HEVC SEI · MP4 · images · audio · docs<br/>archives · pcap · executables · AI artifacts"]
        RECURSE["5 · RECURSE — carved / embedded artifacts<br/>re-enter at 2 in own workdir<br/>bounded: depth, --max-carved-bytes"]
        ADJUDICATE["6 · ADJUDICATE — registry + dedupe<br/>demotions cap severity, never erase<br/>tensor-region carves down-ranked, evidence kept"]
        REPORT["7 · REPORT — verdict + mandatory coverage<br/>ERROR-INCOMPLETE > SUSPECTED-STEGO > ANOMALOUS<br/>> BENIGN-MARKERS > CLEAN · exit 0–4"]
    end

    INTAKE --> IDENTIFY --> TRIAGE --> DISPATCH --> RECURSE --> ADJUDICATE --> REPORT
    RECURSE -. re-enter analysis (bounded) .-> IDENTIFY
    REGISTRY[(versioned registry<br/>bundled + optional Ed25519-signed update)] -.-> ADJUDICATE
    REPORT --> OUT["report.json / report.txt / SARIF<br/>sha256-verified artifacts exported (0600)<br/>unverified carve noise left behind"]
    BATCH["batch mode: supervisor spawns one<br/>--worker-mode subprocess per file,<br/>per-file timeout → aggregated batch report"] -.-> IN
```

Design rules visible in the diagram:

- **Never a silent failure** — a module crash or a missing external tool becomes
  a coverage record (`ran | skipped | unavailable | n/a`), never a crash and
  never a silent CLEAN.
- **Content first** — identification is by magic bytes and structure; the
  filename is only a hint (mismatches are findings).
- **Bounded recursion** — carved/embedded artifacts re-enter the pipeline, but
  depth and total carved bytes are capped.
- **Registry adjudication** — known-benign rules demote, known-attack rules
  escalate; demotions cap severity and never erase evidence.
- **Honest outputs** — only sha256-verified artifacts are exported; unverified
  carve candidates stay in the workdir.