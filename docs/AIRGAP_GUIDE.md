# CodePulse Air-Gap Deployment Guide (`v3.4.0`)

CodePulse runs cleanly in strictly isolated, air-gapped networks (`CODEPULSE_OFFLINE=1` or Settings -> Privacy -> **Strict Air-Gap Mode**).

## 1. Preparing the Offline Bundle (Connected Workstation)

Build the self-contained ZIP archive containing the built CLI, Tree-sitter grammars & language filter metadata, curated offline rule/data packs (`.codepulse.schema.json`, RetireJS/Nuclei/IaC offline datasets), and this guide:

```bash
npm run build
node scripts/build-airgap-bundle.mjs
```

Output default path:
- `apps/desktop/release/CodePulse-AirGap-Bundle-3.4.0.zip`

## 2. Importing on the Air-Gapped Machine

Transfer `CodePulse-AirGap-Bundle-3.4.0.zip` (and optionally your chosen desktop installer or Ollama GGUF weights) into your offline enclave, then import & verify SHA-256 checksums:

```bash
codepulse airgap-bundle import ./CodePulse-AirGap-Bundle-3.4.0.zip
```

`importAirGapBundle` verifies every SHA-256 entry listed in `manifest.json` and rejects path-traversal entries cleanly before writing to `~/.codepulse/models` (or custom `--dir <path>`).

## 3. Running Offline Scans & Local AI

Enable offline mode in environment or settings:

```bash
export CODEPULSE_OFFLINE=1
codepulse scan --repo /path/to/repo --mode fast --json
```

When Strict Air-Gap Mode is active:
- Outbound cloud AI, OSV/EPSS/KEV updates, telemetry, TUF/Sigstore fetches, external WebLLM weight downloads, and external DAST/link crawling are blocked at the transport layer.
- Loopback and RFC1918 local model servers (`Ollama` at `http://127.0.0.1:11434`, `LM Studio`, `llama.cpp`) continue to work normally.
