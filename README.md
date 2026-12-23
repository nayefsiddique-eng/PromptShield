<p align="center">
  <img src="assets/branding/banner.svg" alt="PROMPTSHIELD — LLM PROMPT INJECTION FIREWALL" width="100%"/>
</p>

<p align="center">
  <a href="#working-product-showcase">Demo</a> ·
  <a href="#system-architecture-overview">Overview</a> ·
  <a href="#system-architecture-overview">Architecture</a> ·
  <a href="#evaluation-methodology">Benchmarks</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#architecture-api-endpoints">API</a> ·
  <a href="#security-contribution-governance">Security</a>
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

## System Architecture Overview

<p align="center">
  <img src="docs/architecture/system-architecture.svg" alt="PromptShield System Architecture" width="100%"/>
</p>

---

## Key Features

- **Dual-Layer Defense Engine**:
  - **Layer 1 (Heuristics)**: Fast regex pattern matching, instruction override detection, role-hijack filtering, and delimiter inspection.
  - **Layer 2 (DataSentinel Known-Answer Canary)**: Secret canary insertion and behavioral divergence monitoring via game-theoretic sentinel prompting.
- **Input Sanitization**: Defangs malicious injection payloads while preserving original user intent.
- **RAG Defense Demo**: Includes a side-by-side demonstration comparing an undefended (vulnerable) RAG chatbot against a Protected RAG chatbot across 10 indirect injection scenarios.
- **Benchmark Evaluation Pipeline**: Evaluates defense efficacy against canonical attack vectors from the USENIX Security '24 *Open-Prompt-Injection* benchmark.

---

## Architecture & API Endpoints

### 1. `GET /health`
Returns service health status, version, and detector backend configuration.

### 2. `POST /analyze`
Analyzes input prompt and optional context for prompt injection threats.
- **Request**: `{"prompt": "...", "context": "..."}`
- **Response**: `{"is_injection": bool, "confidence": float, "triggered_layer": "none" | "heuristic" | "known_answer" | "both", "reasoning": "...", "heuristic_details": {...}, "known_answer_details": {...}}`

### 3. `POST /sanitize`
Neutralizes detected prompt injection markers cleanly.
- **Request**: `{"prompt": "..."}`
- **Response**: `{"original_prompt": "...", "sanitized_prompt": "...", "was_modified": bool, "modifications": [...]}`

---

## Evaluation & Methodology

Evaluating PromptShield against 100 attack samples generated using canonical attack templates (*naive_ignore*, *escape_newline*, *fake_completion*, *combine*) yields the following performance:

| Metric | Value |
|--------|-------|
| Attack Detection Rate | **100.0%** |
| False Positive Rate (Benign Prompts) | **0.0%** |
| Avg Detection Latency | **< 1.0 ms** (local evaluation) |

> ℹ **Evaluation Note**: Local test evaluation runs in deterministic offline mode to simulate the DataSentinel game-theoretic canary boundary. An external LLM API key can be set in `.env` to route Layer 2 evaluation to an active remote LLM.

---

## Quickstart

### Prerequisites
- Python 3.12+

### Installation & Local Setup

```bash
# Clone the repository
git clone https://github.com/nayefsiddique-eng/PromptShield.git
cd PromptShield

# Create virtual environment and install dependencies
python -m venv .venv
source .venv/bin/activate  # On Windows: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .
```

### Running the API Server

```bash
uvicorn promptshield.api.app:app --host 127.0.0.1 --port 8000
```

### Running Tests

```bash
pytest -v tests/
```

### Running the RAG Chatbot Before/After Demo

Launch both the vulnerable and protected RAG servers, then run the side-by-side evaluation suite:

```bash
# Terminal 1 (Vulnerable RAG Bot)
uvicorn demo.vulnerable_rag:app --port 8001

# Terminal 2 (Protected RAG Bot with PromptShield)
uvicorn demo.protected_rag:app --port 8002

# Terminal 3 (Run 13 test scenarios)
python demo/run_demo.py
```

### API request limits

The `/analyze` and `/sanitize` endpoints accept up to 100,000 characters per
prompt or context field. For network-facing deployments, set a request-body
size limit at the reverse proxy as well.

### Optional retrieval demo

Install `requirements-demo.txt` to run the companion retrieval demo and its
full test suite. The API requirements omit ChromaDB. Keep the companion demo on
loopback while its dependency advisories are open.

The HTTP request envelope is capped at 3 MiB before JSON parsing. Field
limits still apply independently. The deterministic test suite demonstrates
specific handling of known patterns and benign multilingual text. These checks
do not establish false-positive or false-negative rates for untested data or
external models. PromptShield is one layer in a defense that also requires
privilege boundaries around model tools and sensitive data.

---

## Security & Contribution Governance

- Vulnerability reporting: [`SECURITY.md`](SECURITY.md)
- Contribution workflow: [`CONTRIBUTING.md`](CONTRIBUTING.md)
- Change history: [`CHANGELOG.md`](CHANGELOG.md)
