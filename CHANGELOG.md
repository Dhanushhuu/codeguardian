# Changelog

## 1.1.0 — hardening release (post-audit)

Every item below was found in a full audit of v1.0 and is covered by the automated tests in `tests/`
unless noted. Things that could not be verified in the audit environment (live Groq, live GitHub,
a real browser, the CodeBERT weights) are listed under *Not verified*.

### Security
- **API authentication.** `CODEGUARDIAN_API_KEY` protects every review endpoint (`X-API-Key`). CORS is now an allow-list instead of `*`.
- **Token-abuse path closed.** `POST /review` could make the server's `GITHUB_TOKEN` comment on any PR given a `pr_url`. It now posts only when the API key is configured; PR URLs must be real `github.com/<owner>/<repo>/pull/<n>` URLs; optional `GITHUB_ALLOWED_REPOS` allow-list.
- **Webhook fails closed.** Without `GITHUB_WEBHOOK_SECRET` the endpoint returns 503 instead of accepting unsigned payloads. Payloads are validated; file fetching is paginated, never sends the token to non-GitHub hosts, and fetch failures return 502 instead of an empty "clean" review.
- **LLM cannot silence real findings.** HIGH/CRITICAL Bandit/Semgrep findings can no longer be dismissed by the LLM; code is passed as untrusted data with delimiters and an instruction guard; the LLM sees the code around each finding instead of the first 3,000 characters; LLM-only findings must cite a real line and cannot choose their own filename.
- **Output hygiene.** PDF text is escaped (a filename containing markup used to break PDF generation); PR comments defuse @-mentions and are capped below GitHub's size limit; PDFs are only served from the reports directory.
- Webhook PR fetching: a PR with more files than `MAX_PR_FILES` (default 300) is no longer silently truncated; the report says so and the verdict becomes `incomplete` unless a blocking issue was found. GitHub API failures now say why (HTTP status, rate limit).
- Request limits (files, size), a concurrent-review cap (429), bounded and expiring in-memory job store; submitted source is no longer retained after a review.

### Correctness
- **No more silent "clean".** Failed or missing scanners, skipped files, and skipped LLM stages are collected as *coverage notes*. A review that scanned nothing, or whose static scanner failed, gets the new verdict `incomplete` instead of `approve`.
- **Failed pipelines are failed.** Jobs with a pipeline error are marked `failed` (`/results` returns 409) instead of `complete` with a 500 and a blank UI.
- **LLM output parsing can no longer crash a review** (missing keys, wrong types, non-JSON, arrays) in the security, quality, fix and test agents.
- **The "CodeBERT" layer was a regex heuristic.** With the model off, regex matches were reported as `codebert` and drove the verdict. Now CodeBERT runs only when enabled and loadable, the heuristic is a separate opt-in layer, and both are informational (LOW, no verdict impact). Heuristic bugs fixed: `ast.literal_eval(` and `.eval(` no longer match, real line numbers, comments ignored.
- **Fix agent:** snippets come from real lines (was `line*40` characters); fixes are chosen most-severe-first and de-duplicated per line (was: first 10, unsorted); empty replacements are rejected (an empty string used to be "validated"); indented fragments are accepted; the quoted original must exist in the file; non-Python fixes are no longer pretended to be validated; guidance templates now match real Bandit/Semgrep category names (was 1 of 8).
- **Test writer:** no longer claims fixes were applied; security tests are `xfail` against unpatched code; output must parse; the dead jest branch is gone (Python only, now stated); test code is requested as a code block rather than a JSON string.
- Quality: a flat `elif` chain is no longer reported as deep nesting.
- Semgrep: return code checked, `--metrics=off`, `--disable-version-check`, snippet taken from source (OSS Semgrep returns "requires login"), `SEMGREP_CONFIG` for offline rules. Bandit: parse errors reported.
- Parser: `ast_available` is only true if parsing succeeded; the UI's language selection now applies to extensionless files.
- API: the event log is now genuinely live (it used to appear all at once at the end).

### Features
- Diff-aware PR review: only findings on changed lines (`REVIEW_CHANGED_LINES_ONLY`).
- The LLM also reviews files with no scanner findings (`LLM_REVIEW_CLEAN_FILES`).
- LLM stages run in parallel (`LLM_CONCURRENCY`) with timeouts and retries.
- Web UI: live polling, `incomplete` verdict, coverage notes panel, PDF download, keyboard/ARIA accessibility, small-screen layout, CSS moved out of the component.

### Project
- 134 pytest tests (fake LLM, mocked GitHub HTTP, offline Semgrep rules) and a GitHub Actions workflow (pytest on Python 3.10/3.12, frontend lint + build).
- Requirements split into runtime / ML / dev; unused packages removed (`langchain`, `python-jose`, `aiofiles`, `sse-starlette`, `python-multipart`); version ranges added.
- `.env.example` and `LICENSE` added (the README already referenced both).
- `finetuning/train_codebert_fixed.py` now runs as a normal script (it was a Colab cell with `!pip`); `finetuning/train.py` removed (not what produced the reported numbers, evaluated on the test split, used an argument removed from current `transformers`).
- `scripts/smoke_live.py`: real-Groq and real-signed-webhook checks to run with your own keys.
- Helper scripts rewritten (`run_review.py`, `check_result.py`); redundant `send_review.py` and the duplicate `frontend/App.jsx` removed.
- README and EVALUATION.md corrected to match the code.

### Not verified
- Real Groq responses, real GitHub webhooks/comments (an attempted live PR fetch was rate-limited by GitHub, 60 requests/hour unauthenticated), behaviour in a real browser, the CodeBERT model, Semgrep with the live registry rules, and Python 3.10/3.11 (tests were run on 3.12).
- The *Bandit only* benchmark row was reproduced; the Semgrep and CodeBERT rows were not re-run.
