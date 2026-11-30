<div align="center">

# 🛡️ CodeGuardian

### Multi-agent code security & quality review

[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![LangGraph](https://img.shields.io/badge/LangGraph-FF6B35?style=for-the-badge&logo=langchain&logoColor=white)](https://langchain.com)
[![React](https://img.shields.io/badge/React-18-61DAFB?style=for-the-badge&logo=react&logoColor=black)](https://react.dev)
[![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

Built by **Dhanush Kumar** · Final-year B.E. (AI & ML) · 2026

</div>

> **Status.** v1.1: a student project built to learn and demonstrate multi-agent system design, hardened after a full code audit (see [CHANGELOG.md](CHANGELOG.md)). The detection layers were measured on a small labelled Python benchmark (see [Results](#results)); several components have not been evaluated yet (see [Component status](#component-status)). Read [EVALUATION.md](EVALUATION.md) before drawing conclusions about accuracy.

---

## Table of contents

[What it does](#what-it-does) · [How it works](#how-it-works) · [Detection layers](#detection-layers) · [Component status](#component-status) · [Results](#results) · [CodeBERT classifier](#codebert-classifier) · [Quick start](#quick-start) · [API reference](#api-reference) · [Security notes](#security-notes) · [Tech stack](#tech-stack) · [Project structure](#project-structure) · [Environment variables](#environment-variables) · [Reproducing the evaluation](#reproducing-the-evaluation) · [Known limitations](#known-limitations) · [Roadmap](#roadmap)

---

## What it does

CodeGuardian reviews code submitted manually through the API or UI, or arriving as a GitHub pull request via webhook. It:

1. **Parses** the code into files and, for Python, function-level units (the language is taken from the file extension; JavaScript/TypeScript files are scanned but not split into functions).
2. **Scans** each file with Bandit and Semgrep, then has an **LLM review the findings** (including files the scanners found nothing in): dismiss MEDIUM/LOW false positives with an explanation, add exploitation context, and flag additional issues. An experimental CodeBERT layer is available but off by default and purely informational.
3. **Reviews quality** in parallel with Radon complexity metrics, AST checks and an LLM quality review.
4. **Suggests fixes** (LLM-written, guided by per-category advice) and checks each one: for Python, the replacement must parse and the code it claims to replace must really exist in the file. Fixes are **suggestions, never applied automatically**.
5. **Writes pytest tests** for Python files.
6. **Reports** a verdict (`approve`, `comment`, `request_changes`, or `incomplete`), a structured GitHub PR comment, and a PDF audit report. When a PR diff is available only the **lines the PR changed** are reviewed.
7. **Says what it could not do.** Skipped files, failed scanners and skipped LLM stages are listed as *coverage notes* in every report. An empty result with a failed scanner is reported as `incomplete`, never as `approve`.

---

## How it works

```
        GitHub PR (webhook)  or  POST /review
                       │
                       ▼
        ┌──────────────────────────────┐
        │         PARSER AGENT         │
        │ language detection · AST     │
        │ function-level code units    │
        └──────────────┬───────────────┘
                       │
             LangGraph fan-out (parallel)
              ┌────────┴─────────┐
              ▼                  ▼
   ┌────────────────────┐  ┌──────────────────┐
   │   SECURITY AGENT   │  │  QUALITY AGENT   │
   │ files scanned      │  │ Radon CC / MI    │
   │ concurrently       │  │ AST checks       │
   │ (thread pool, 4)   │  │ LLM quality      │
   │ per file, in order:│  │ review           │
   │  Bandit → Semgrep  │  └────────┬─────────┘
   │  → CodeBERT (opt.) │           │
   │ then LLM review of │           │
   │ the findings       │           │
   └─────────┬──────────┘           │
             └────────┬─────────────┘
                      │ merged results (fan-in)
                      ▼
        ┌──────────────────────────────┐
        │          FIX AGENT           │
        │ LLM fixes + per-category tips│
        │ checked: parses · original ok│
        └──────────────┬───────────────┘
                       ▼
        ┌──────────────────────────────┐
        │      TEST WRITER AGENT       │
        │ pytest (Python files only)   │
        └──────────────┬───────────────┘
                       ▼
        ┌──────────────────────────────┐
        │        REVIEWER AGENT        │
        │ verdict · GitHub PR comment  │
        │ PDF report · coverage notes  │
        └──────────────────────────────┘
```

**Parallelism, precisely.** After parsing, LangGraph runs the Security and Quality agents in parallel. Inside the Security agent, a `ThreadPoolExecutor` (4 workers) scans several files concurrently, while Bandit and Semgrep are applied **sequentially** to each individual file (`_scan_file()`). The LLM stages (triage, quality review, fix generation, test generation) each run their per-file/per-finding calls in a small thread pool (`LLM_CONCURRENCY`, default 3, to respect Groq's free-tier rate limits). Progress events are published to the API as each stage finishes, so the UI log is live.

---

## Detection layers

| # | Layer | Tool | What it covers |
|---|---|---|---|
| 1 | Static analysis | Bandit | Python checks with CWE mapping: SQL injection, shell injection, hardcoded passwords, weak crypto, insecure deserialization, and more |
| 2 | Pattern matching | Semgrep | Community rules for Python, JavaScript and TypeScript; custom YAML rules supported |
| 3 | ML classifier (optional, off by default) | CodeBERT | Function-level binary classifier fine-tuned on CodeXGLUE Defect Detection (Devign, C code). **Measured not to transfer to Python**, see [below](#codebert-classifier). Informational only: findings are capped at LOW and never change the verdict |
| 4 | Regex heuristic (optional, off by default) | `ENABLE_HEURISTIC_SCANNER=true` | A few regular expressions over Python functions, reported as `source="heuristic"`. Not evaluated; informational only |
| 5 | LLM review | LLaMA 3.3 70B (Groq) | Reviews the scanner findings (and files with no findings). It may dismiss MEDIUM/LOW findings with an explanation but **cannot dismiss HIGH/CRITICAL Bandit/Semgrep findings** (a human must); it adds exploitation context and can add issues, which must point at a real line of the file. Code is passed to it as untrusted data |

Bandit and Semgrep carry the findings. See [Results](#results) for what each layer was measured to add.

---

## Component status

"Tested" means covered by the automated suite in `tests/` (134 tests, run in a fresh virtualenv during the v1.1 audit). The LLM-dependent parts are tested with a fake model only, and GitHub calls with mocked HTTP responses; **no automated test calls the real Groq or GitHub APIs.** `scripts/smoke_live.py` (below) exists so you can check those two paths yourself.

| Component | Status |
|---|---|
| Parser agent | Implemented and tested (extension-based language detection with a hint fallback, changed-line extraction, skipped-file reporting) |
| Bandit + Semgrep detection | Implemented and tested; failures are reported, not hidden. Measured on a 48-snippet Python benchmark (raw tools; see [EVALUATION.md](EVALUATION.md)) |
| CodeBERT classifier / regex heuristic | Optional, informational only (LOW severity, no verdict impact). CodeBERT is measured **not to transfer to Python** |
| LLM review of findings | Implemented; behaviour with a fake model is tested. **Not evaluated** with the real model: no measured false-positive dismissal rate, no adversarial prompt-injection evaluation |
| Quality agent | Implemented and tested; not part of the evaluation so far |
| Fix agent | Implemented; "validated" means *parses (Python only) and the quoted original exists in the file*. Fixes are not applied or re-scanned |
| Test Writer agent | Implemented for Python only; output must parse as Python. **Not evaluated** (a demo run before v1.1 reported 0 generated test files) |
| Reviewer agent: verdict, PR comment, PDF report | Implemented and tested (including the `incomplete` verdict, comment size cap, @-mention defusing, PDF escaping) |
| GitHub webhook intake | Implemented and tested with signed fake payloads; **never run against live GitHub** |
| Fetching PR files from GitHub | Pagination, removed files, token handling and truncation are tested against mocked responses; a run against live GitHub could not be completed during the audit (rate-limited) |
| Web UI | Builds and lints cleanly; exercised through the Vite dev proxy with `curl`; **not tested in a browser** |

---

## Results

### Ablation on a labelled Python benchmark

48 hand-written Python snippets: 24 vulnerable and 24 matched safe versions. All severities reported:

| Configuration | Precision | Recall | False-positive rate |
|---|---|---|---|
| Bandit only | 85% | 71% | 12% |
| Bandit + Semgrep | 86% | 75% | 12% |
| Bandit + Semgrep + CodeBERT | 50% | 100% | 100% |
| CodeBERT alone | 50% | 100% | 100% |

- Bandit and Semgrep catch all 17 pattern-style cases (SQL injection, `shell=True`, pickle and similar) but almost none of the 7 semantic ones (missing authorization, IDOR, SSRF and similar): 0 of 7 for Bandit, 1 of 7 with Semgrep added.
- CodeBERT flagged **every** snippet, so adding it made the ensemble worse.
- The benchmark is small and hand-written, and it favours rule-based tools on pattern-style cases. It is a smoke test, not a benchmark. Full tables, confidence intervals and caveats are in [EVALUATION.md](EVALUATION.md).
- These rows come from running the Bandit/Semgrep command-line tools and the CodeBERT model directly (`evaluation/eval_ablation.py`), not the full pipeline. The *Bandit only* row was independently reproduced during the v1.1 audit. The full pipeline (LLM review, fixes, test generation) has **not** been scored yet; those cells are marked TBD in [EVALUATION.md](EVALUATION.md).

### Demo run

Earlier versions of this README quoted a demo run (24 security findings, 10 fixes, 0 test files). **Those figures are withdrawn**: that run predates the v1.1 fixes and counted a regex heuristic that was reported under the name "codebert". Run `python run_review.py` to see what the current code reports on `data/samples/vulnerable_example.py`. The same line is often reported by more than one layer (for example the `shell=True` call), so the finding count overstates the number of distinct issues. Treat any run on the sample as a demonstration, not a measurement.

---

## CodeBERT classifier

CodeBERT was fine-tuned as a binary vulnerability classifier on CodeXGLUE Defect Detection (Devign: 21,854 training functions, **written in C**).

| Item | Value |
|---|---|
| Setup | Full fine-tuning, 3 epochs, batch size 8, learning rate 2e-5, max length 512, fp16, seed 42 |
| Model selection | Best checkpoint by validation F1; the test set was evaluated once at the end |
| Test accuracy | 61.5% (majority-class baseline 54.1%) |
| Test F1 / precision / recall | 0.578 / 0.582 / 0.574 |
| Script | [`finetuning/train_codebert_fixed.py`](finetuning/train_codebert_fixed.py) |
| Raw results | `eval_results.json`, written next to the model by the training run (**not committed**; add it to the repo to make these figures checkable) |

These C-language figures are in line with commonly reported CodeBERT results on this noisy benchmark: a weak signal, about 7 points above always guessing "safe".

**Transfer to Python.** On the Python benchmark above, the model assigned P(vulnerable) ≈ 0.998 to every snippet (ROC-AUC 0.544, false-positive rate 100%). Two control experiments confirm this is a domain effect and not a bug: on 300 Devign test functions (C) the same inference code gives 63.7% accuracy and flags 46% of functions, while on 148 long, real Python standard-library functions it returns 0.998 for every one. The model is therefore **not counted as a detector**: it is off by default (`USE_FINETUNED_MODEL=false`, in which case it produces no output at all), and when enabled its findings are informational (LOW severity, no verdict impact). If it is enabled but cannot be loaded, the report says so instead of silently substituting something else.

The weights (~500 MB) are not stored in this repository. To reproduce them, run `python finetuning/train_codebert_fixed.py` (about 35–40 minutes on a Colab T4; it works as a plain script or pasted into a Colab cell) after `pip install -r requirements-ml.txt`, and place the output folder at the path in `CODEBERT_MODEL_PATH`.

**Planned:** fine-tune on a Python vulnerability dataset with project-level train/test splits and re-run the same benchmark.

---

## Quick start

### Prerequisites

- Python 3.10+ (the test suite was run on 3.12; CI also targets 3.10)
- Node.js 18+ (frontend only)
- A [Groq API key](https://console.groq.com) (free tier; subject to rate limits). **Optional**: without it you still get Bandit/Semgrep and the static quality checks, and the report states that the LLM stages were skipped.
- A [GitHub token](https://github.com/settings/tokens) (only for PR comments and webhooks)

### Setup

```bash
git clone https://github.com/Dhanushhuu/codeguardian
cd codeguardian

python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt   # add requirements-ml.txt only for the CodeBERT experiments

cp .env.example .env              # then set GROQ_API_KEY (and the GitHub values if you use them)
```

### Run the API

```bash
# Start the API server
uvicorn api.main:app --reload --port 8000

# In a new terminal: run a review (optionally pass your own file)
python run_review.py [path/to/file.py]

# Interactive API docs (Swagger UI)
# http://localhost:8000/docs
```

`run_review.py` submits `data/samples/vulnerable_example.py` (or the file you pass), follows the live progress log, and saves the full report to `review_result.json`. It reads `CODEGUARDIAN_URL` and `CODEGUARDIAN_API_KEY` from the environment.

**Local vs. shared use.** With `CODEGUARDIAN_API_KEY` empty (the default) the endpoints are open and `POST /review` will **never** post to GitHub: that is for use on your own machine only. Set `CODEGUARDIAN_API_KEY` before exposing the API to anyone else; see [Security notes](#security-notes).

### Run the frontend

```bash
cd frontend
npm install
npm run dev
# Open http://localhost:5173
```

The dev server proxies API calls, so the browser stays same-origin. If you set `CODEGUARDIAN_API_KEY` on the API, put the same value in your shell or in `frontend/.env.local`; the dev server adds it to proxied requests, so it is never shipped in the browser bundle. If you host the UI separately from the API, set `VITE_API_BASE` and list the UI's origin in `CORS_ALLOW_ORIGINS`.

### Run the tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q                       # 134 tests; no API keys or network access needed
python tests/test_pipeline.py --tools-only   # legacy scripted smoke test of the individual tools

cd frontend && npm run lint && npm run build
```

The suite uses a fake LLM, mocked GitHub HTTP responses and a small local Semgrep rule file (`tests/fixtures/semgrep_rules.yml`), so it is deterministic and offline. It does not call Groq or GitHub. `python tests/test_pipeline.py` (without `--tools-only`) runs the full pipeline against the real Groq API if `GROQ_API_KEY` is set.

### Live smoke tests (your keys, your machine)

The automated suite cannot exercise the two integrations that matter most in production, so there is a script for them:

```bash
# 1. Full pipeline with the REAL Groq API: reports whether triage, fixes and tests actually worked
python scripts/smoke_live.py groq

# 2. A correctly signed webhook sent to your running API for a real PR (the API fetches it from GitHub).
#    If GITHUB_TOKEN is set, the API WILL POST A COMMENT on that PR, so the script asks you to confirm.
python scripts/smoke_live.py webhook --repo OWNER/REPO --pr 1 [--i-understand-this-may-comment]
```

Both print what they observed and exit non-zero on failure; neither measures accuracy. Unauthenticated GitHub API calls are limited to 60 requests per hour per IP, so set `GITHUB_TOKEN` for the webhook check.

**Notes.** Semgrep's native Windows support is limited, so Linux, macOS or WSL is recommended. By default Semgrep downloads its rules from the Semgrep registry, so it needs network access; set `SEMGREP_CONFIG` to a local rules file to run offline. Code submitted for review is sent to a third-party LLM provider (Groq) when `GROQ_API_KEY` is set; do not submit proprietary code you are not allowed to share.

---

## API reference

All review endpoints require the header `X-API-Key: <CODEGUARDIAN_API_KEY>` when that variable is set.

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/` | none | Health check (reports whether auth and the webhook are enabled) |
| `POST` | `/review` | API key | Submit code: `{"files": [{"filename", "content", "language"?, "patch"?}], "pr_url"?}`. Limits: `MAX_FILES` files, `MAX_FILE_CHARS` characters each. Returns `429` if `MAX_ACTIVE_REVIEWS` reviews are already running |
| `GET` | `/status/{id}` | API key | `queued`/`running`/`complete`/`failed`, the event log so far (live), `error`, and `warnings` |
| `GET` | `/stream/{id}` | API key | SSE stream of the same events (for `curl` and other clients; browsers cannot send the key header, so the UI polls `/status`) |
| `GET` | `/results/{id}` | API key | Full JSON report. `202` while running, `409` if the review failed |
| `GET` | `/results/{id}/pdf` | API key | Download the PDF report |
| `POST` | `/webhook/github` | HMAC signature | GitHub pull-request webhook. Returns `503` unless `GITHUB_WEBHOOK_SECRET` is set; `401` on a bad signature |

`language` is only a hint, used when the file name has no recognised extension. A review that cannot analyse anything completes with verdict `incomplete`, not `approve`.

```bash
curl -s -X POST localhost:8000/review -H "X-API-Key: $CODEGUARDIAN_API_KEY" -H 'Content-Type: application/json' \
  -d '{"files":[{"filename":"app.py","content":"import subprocess\nsubprocess.run(x, shell=True)"}]}'
```

---

## Security notes

- **Authentication.** Set `CODEGUARDIAN_API_KEY` for any non-local deployment. Terminate TLS in front of the API; the key is sent in a header.
- **GitHub comments.** Comments are posted only (a) from the signed webhook, or (b) from `POST /review` when the API key is configured. The PR URL must be a `https://github.com/<owner>/<repo>/pull/<n>` URL. Set `GITHUB_ALLOWED_REPOS` to restrict which repositories can be reviewed or commented on, and give `GITHUB_TOKEN` the minimum scopes.
- **Webhook.** Fail-closed: no `GITHUB_WEBHOOK_SECRET`, no webhook.
- **CORS.** Only the origins in `CORS_ALLOW_ORIGINS` (default: the local Vite dev server).
- **Untrusted code.** Submitted code is only parsed and statically scanned, never executed. It is also shown to the LLM, wrapped in markers with an instruction to treat it as data, and the LLM cannot dismiss HIGH/CRITICAL scanner findings. This reduces, but is not proven to eliminate, prompt-injection risk (it has been tested with a fake model only).
- **Output hygiene.** Text derived from code or the LLM is escaped in PDFs and has @-mentions defused in PR comments, which are also capped below GitHub's size limit.
- **Data leaving your machine.** With `GROQ_API_KEY` set, code (windows around findings for large files) is sent to Groq.
- **No persistence or rate limiting beyond a concurrency cap.** Jobs live in process memory and expire (`JOB_TTL_SECONDS`); submitted source is not retained after a review completes.

---

## Tech stack

| Component | Technology |
|---|---|
| Agent framework | LangGraph (parallel fan-out, shared state) |
| LLM | Groq, LLaMA 3.3 70B |
| Python security | Bandit |
| Multi-language security | Semgrep |
| ML classifier | CodeBERT (`microsoft/codebert-base`), Hugging Face Transformers, PyTorch |
| Code quality | Radon (cyclomatic complexity, maintainability index) |
| GitHub integration | PyGithub, webhooks |
| PDF reports | ReportLab |
| Backend | FastAPI (in-memory job store, SSE endpoint) |
| Frontend | React, Vite (polls `/status`) |
| Tests / CI | pytest (fake LLM, offline Semgrep rules), GitHub Actions |

The default setup uses free tiers (Groq, GitHub), so it has no required paid services; free-tier rate limits apply.

---

## Project structure

```
codeguardian/
├── agents/
│   ├── parser_agent.py         # File parsing, skipped-file notes
│   ├── security_agent.py       # Concurrent per-file scan + guarded LLM triage
│   ├── quality_agent.py        # Radon + AST + LLM quality review
│   ├── fix_agent.py            # Fix selection (severity-ordered, de-duplicated) + validation
│   ├── test_writer_agent.py    # pytest generation (Python files)
│   └── reviewer_agent.py       # Verdict, GitHub PR comment, PDF report
├── tools/
│   ├── pr_parser.py            # Language detection, function extraction, diff parsing
│   ├── bandit_scanner.py       # Bandit with CWE / OWASP mapping; reports failures
│   ├── semgrep_scanner.py      # Semgrep integration; reports failures
│   ├── codebert_classifier.py  # Optional CodeBERT + opt-in regex heuristic (informational)
│   ├── quality_analyzer.py     # Radon + AST quality checks
│   ├── llm_utils.py            # Shared LLM client, tolerant JSON parsing, prompt guards
│   └── diff_scope.py           # "Only changed lines" scoping for PRs
├── graph/
│   ├── state.py                # ReviewState (annotated for parallel nodes)
│   └── pipeline.py             # LangGraph graph; streams progress events
├── api/
│   └── main.py                 # FastAPI: auth, webhook, job store, SSE, PDF download
├── frontend/
│   └── src/App.jsx, App.css    # React dashboard with live agent log
├── finetuning/
│   └── train_codebert_fixed.py # Training script behind the reported results
├── evaluation/
│   ├── eval_ablation.py        # Ablation + Python-transfer harness
│   └── codebert_controls.py    # Control experiments for the transfer result
├── data/samples/
│   └── vulnerable_example.py   # Sample file with planted vulnerabilities
├── tests/                      # pytest suite + fixtures (fake LLM, offline Semgrep rules)
├── .github/workflows/ci.yml    # pytest + frontend lint/build
├── scripts/smoke_live.py       # Live checks you run with your own keys: real Groq, real signed webhook
├── run_review.py               # Submit + follow a review from the command line
├── check_result.py             # Follow an existing review by id
├── requirements.txt            # Runtime
├── requirements-ml.txt         # Optional: CodeBERT / training / evaluation
├── requirements-dev.txt        # Runtime + pytest
├── .env.example
├── CHANGELOG.md
├── EVALUATION.md
├── LICENSE
└── README.md
```

Result files written by your own training/evaluation runs (`finetuning/results/`, `evaluation/results/`) are not part of the repository.

---

## Environment variables

[`.env.example`](.env.example) lists every variable with its default. The important ones:

| Variable | Default | Purpose |
|---|---|---|
| `GROQ_API_KEY` | _(unset)_ | Enables the LLM stages. Without it they are skipped and the report says so |
| `CODEGUARDIAN_API_KEY` | _(unset)_ | Requires `X-API-Key` on review endpoints and allows `/review` to post PR comments. **Set it for any shared deployment** |
| `GITHUB_WEBHOOK_SECRET` | _(unset)_ | **Required** for `/webhook/github` (returns 503 without it). e.g. `openssl rand -hex 32` |
| `GITHUB_TOKEN` | _(unset)_ | Fine-grained token: repo read + PR write. Needed to fetch PR files and post comments |
| `GITHUB_ALLOWED_REPOS` | _(unset = any)_ | Comma-separated `owner/repo` allow-list |
| `CORS_ALLOW_ORIGINS` | local Vite dev origins | Browser origins allowed to call the API |
| `REVIEW_CHANGED_LINES_ONLY` | `true` | For PRs with a diff, report only findings on changed lines |
| `SEMGREP_CONFIG` | `p/python` etc. | Rules file/dir for offline Semgrep, or another registry ruleset |
| `LLM_CONCURRENCY` / `LLM_TIMEOUT_SECONDS` / `LLM_MAX_RETRIES` | `3` / `60` / `2` | LLM call behaviour |
| `LLM_REVIEW_CLEAN_FILES` | `true` | Also LLM-review files the scanners found nothing in |
| `USE_FINETUNED_MODEL` / `CODEBERT_MODEL_PATH` | `false` / `data/models/...` | Experimental CodeBERT layer (informational) |
| `ENABLE_HEURISTIC_SCANNER` | `false` | Experimental regex layer (informational) |
| `MAX_FILES`, `MAX_FILE_CHARS`, `MAX_PR_FILES` (300), `MAX_ACTIVE_REVIEWS`, `JOB_TTL_SECONDS`, `MAX_JOBS`, `MAX_FIXES`, `MAX_TEST_FILES` | see `.env.example` | Limits |
| `REPORT_OUTPUT_DIR`, `LOG_LEVEL` | `data/reports`, `INFO` | Misc |

---

## Reproducing the evaluation

See [EVALUATION.md, section 5](EVALUATION.md#5-reproducing-these-results). In short:

```bash
pip install -r requirements-ml.txt
python evaluation/eval_ablation.py --model-dir <path to CodeBERT folder> --out evaluation/results
python evaluation/codebert_controls.py --model-dir <path to CodeBERT folder>
```

---

## Known limitations

- The Python benchmark is small (48 snippets), hand-written and not representative of real repositories; there is no JS/TS evaluation yet. The raw result files of the original runs are not committed.
- Rule-based tools miss semantic flaws (authorization, IDOR, SSRF and similar). The LLM stage may find some, but it has not been measured, so no component has been shown to catch them reliably.
- The LLM stages have only been tested with a fake model. Behaviour against the real Groq API, including prompt-injection attempts, is unmeasured. LLM-suggested findings are accepted only if they cite a real line.
- Fixes are validated for syntax (Python only) and for quoting real code, not for whether they remove the finding or are secure. They are never applied.
- Generated tests are Python-only, must parse, and have not been run or evaluated. They are written against the *unpatched* code, so security tests are marked `xfail`.
- The same issue reported by several layers may appear more than once (no cross-tool de-duplication yet); fix generation de-duplicates by file and line.
- In PR mode, findings on lines the PR did not change are hidden by design (`REVIEW_CHANGED_LINES_ONLY`); a vulnerability that a change merely *exposes* in untouched code can be missed.
- Semgrep needs network access to the rule registry unless `SEMGREP_CONFIG` points at local rules; when it cannot run, the review is marked incomplete rather than clean.
- CodeBERT does not transfer from C to Python (see above).
- Job state is held in the API process's memory (bounded, expiring); it is not designed for multiple workers or persistence across restarts.
- The webhook and the GitHub comment path have never been run against live GitHub, and the UI has not been tested in a real browser.

## Roadmap

1. Score the full pipeline (LLM review, fixes, test generation) on the labelled benchmark and fill the TBD cells in `EVALUATION.md`; commit the raw result files.
2. De-duplicate findings across tools by file, line and weakness type; recalibrate severities.
3. Re-scan patched code after each fix and report how many fixes actually clear the finding.
4. Evaluate the LLM triage step adversarially (prompt injection) and measure its false-positive dismissal rate.
5. Persistent job store (SQLite) and per-client rate limiting; SARIF output and a GitHub check run instead of a plain comment.
6. Fine-tune a Python-capable classifier with project-level splits and re-run the benchmark.

---

<div align="center">

**Built with LangGraph · Groq · Bandit · Semgrep · CodeBERT · FastAPI · React**

*Final-year project, B.E. Artificial Intelligence & Machine Learning, 2026*

</div>
