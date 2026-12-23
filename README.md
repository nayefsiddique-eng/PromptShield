<p align="center">
  <img src="assets/branding/banner.svg" alt="PROMPTSHIELD — LLM PROMPT INJECTION FIREWALL" width="100%"/>
</p>

<p align="center">
  <a href="#problem-statement">Problem</a> ·
  <a href="#proposed-solution">Solution</a> ·
  <a href="#core-capabilities">Capabilities</a> ·
  <a href="#system-architecture">Architecture</a> ·
  <a href="#installation">Installation</a> ·
  <a href="#testing--evaluation">Testing</a> ·
  <a href="#security-considerations">Security</a>
</p>

---

**PROMPTSHIELD** — Model-agnostic game-theoretic middleware inspired by DataSentinel (IEEE S&P 2025).

## Working Product Showcase

<p align="center">
  <img src="assets/demos/demo.gif" alt="PROMPTSHIELD Live Demonstration" width="92%"/>
</p>

| Health Endpoint | Mobile |
| :---: | :---: |
| ![Health Endpoint](assets/screenshots/health-endpoint.png) | ![Mobile](assets/screenshots/mobile.png) |

| Overview |
| :---: |
| ![Overview](assets/screenshots/overview.png) |

---

## Problem Statement

LLM and RAG pipelines blend trusted system instructions with untrusted retrieved documents, enabling direct and indirect prompt injection hijacking.

## Proposed Solution

PromptShield provides FastAPI `/analyze` and `/sanitize` middleware combining fast regex/delimiter heuristics with a game-theoretic DataSentinel known-answer canary boundary.

---

## Core Capabilities

- Dual-layer detection: deterministic heuristics + DataSentinel canary divergence checking
- Prompt sanitization neutralizing injection markers while preserving benign user queries
- Side-by-side Vulnerable vs Protected RAG demonstration servers across 13 test scenarios

---

## System Architecture

<p align="center">
  <img src="docs/architecture/system-architecture.svg" alt="PROMPTSHIELD System Architecture" width="100%"/>
</p>

```mermaid
flowchart LR
  Req[Prompt + RAG Context] --> L1[Layer 1: Heuristics]
  L1 --> L2[Layer 2: DataSentinel Canary]
  L2 --> San[Sanitizer / Block Decision]
```

---

## Technology Stack

Python 3.12+, FastAPI, Pydantic, Pytest

---

## Installation

```bash
git clone https://github.com/nayefsiddique-eng/PromptShield.git
cd PromptShield && pip install -r requirements.txt && pip install -e .
uvicorn promptshield.api.app:app --host 127.0.0.1 --port 8000
```

See [`.env.example`](.env.example) for required environment variables and [`CONTRIBUTING.md`](CONTRIBUTING.md) for development guidelines.

## API & Interactive Documentation

When running locally, interactive OpenAPI / Swagger documentation is served at `http://127.0.0.1:8000/docs`.

---

## Testing & Evaluation

- **Local Evaluation:** `pytest -v tests/` (`< 1.0 ms` deterministic local check on canonical *naive_ignore*, *escape_newline*, *fake_completion*, and *combine* vectors).

---

## Security Considerations

HTTP request envelopes are capped at 3 MiB and fields at 100,000 chars. PromptShield is a defense-in-depth layer alongside strict tool privilege boundaries.

See [`SECURITY.md`](SECURITY.md) for vulnerability reporting and disclosure practices.

## Known Limitations

Offline deterministic mode simulates the Layer 2 canary boundary; live remote LLM evaluation requires an external API key.

## Roadmap

- Async streaming token-window inspection for tool-calling agents
