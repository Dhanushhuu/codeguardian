import { useState, useEffect, useRef } from "react";
import "./App.css";

// Same-origin by default: the Vite dev server proxies /review, /status, /results and /stream
// to the API (and injects CODEGUARDIAN_API_KEY server-side, so no secret reaches the browser).
// Set VITE_API_BASE only if the UI is hosted separately from the API.
const API_BASE = import.meta.env.VITE_API_BASE ?? "";

// ─── Severity helpers ─────────────────────────────────────────────────────────

const SEV_CLASS = { critical: "sev-critical", high: "sev-high", medium: "sev-medium", low: "sev-low" };
const SEV_COLOR = { critical: "c-critical",   high: "c-high",   medium: "c-medium",   low: "c-low"   };
const SEV_ICON  = { critical: "🔴", high: "🟠", medium: "🟡", low: "🔵" };

const VERDICT_CONFIG = {
  approve:         { icon: "✅", label: "Approved",         cls: "verdict-approve" },
  comment:         { icon: "⚠️", label: "Needs Attention",  cls: "verdict-comment" },
  request_changes: { icon: "🚫", label: "Changes Required", cls: "verdict-changes" },
  incomplete:      { icon: "❓", label: "Incomplete",       cls: "verdict-incomplete" },
};

// ─── Sample vulnerable code for quick testing ─────────────────────────────────

const SAMPLE_CODE = `import pickle
import subprocess
import hashlib

def authenticate(username, password):
    # Hardcoded credentials — never do this
    if password == "admin123":
        return True
    return False

def get_user(user_id, cursor):
    # SQL injection vulnerability
    query = "SELECT * FROM users WHERE id = " + user_id
    cursor.execute(query)
    return cursor.fetchone()

def run_command(user_input):
    # Shell injection vulnerability
    result = subprocess.run(user_input, shell=True, capture_output=True)
    return result.stdout

def load_session(data):
    # Insecure deserialization
    return pickle.loads(data)

def hash_password(password):
    # Weak cryptography
    return hashlib.md5(password.encode()).hexdigest()
`;

// ─── Components ───────────────────────────────────────────────────────────────

function IssueItem({ issue }) {
  const [open, setOpen] = useState(false);
  const isFP = issue.false_positive;

  return (
    <div
      className="issue-item"
      style={{ opacity: isFP ? 0.5 : 1 }}
      role="button"
      tabIndex={0}
      aria-expanded={open}
      onClick={() => setOpen(o => !o)}
      onKeyDown={e => {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setOpen(o => !o); }
      }}
    >
      <div className="issue-header">
        <span className={`issue-severity ${SEV_CLASS[issue.severity] || ""}`}>
          {issue.severity}
        </span>
        <span className="issue-source">{issue.source}</span>
        <span className="issue-category">{issue.category}</span>
        {isFP && <span className="fp-badge">false positive</span>}
        <span className="issue-file">{issue.filename}:{issue.line}</span>
      </div>
      <div className="issue-desc">{issue.description}</div>
      {open && issue.code_snippet && (
        <div className="code-block">{issue.code_snippet}</div>
      )}
      {open && isFP && issue.fp_reason && (
        <div style={{ marginTop: 8, fontSize: 12, color: "var(--muted)", fontFamily: "var(--mono)" }}>
          Dismissed: {issue.fp_reason}
        </div>
      )}
    </div>
  );
}

function FixCard({ fix }) {
  return (
    <div className="fix-card">
      <div className="fix-title">
        <span>{fix.filename}</span>
        <span
          className={fix.validated ? "fix-validated" : "fix-warn"}
          title={fix.validation_note || "Parses and the quoted original was found in the file. Not proof the fix is correct."}
        >
          {fix.validated ? "✓ checked" : "⚠ needs careful review"}
        </span>
      </div>
      <div style={{ fontSize: 13, color: "var(--muted)", marginBottom: 8 }}>{fix.description}</div>
      <div className="diff-row">
        <div>
          <div className="diff-label diff-before">Before</div>
          <div className="code-block" style={{ borderColor: "#ff4d6a20" }}>{fix.original}</div>
        </div>
        <div>
          <div className="diff-label diff-after">After</div>
          <div className="code-block" style={{ borderColor: "#4dffc320" }}>{fix.fixed}</div>
        </div>
      </div>
      {fix.validation_note && (
        <div style={{ marginTop: 10, fontSize: 12, color: "var(--yellow)" }}>Check: {fix.validation_note}</div>
      )}
      {fix.explanation && (
        <div style={{ marginTop: 10, fontSize: 12, color: "var(--muted)" }}>{fix.explanation}</div>
      )}
    </div>
  );
}

function TestCard({ test }) {
  return (
    <div className="fix-card">
      <div className="fix-title">
        <span>{test.filename}</span>
        <span className="fix-validated">{test.framework}</span>
      </div>
      <div style={{ fontSize: 12, color: "var(--muted)", marginBottom: 8 }}>
        Covers: {(test.covers || []).join(", ")}
      </div>
      <div className="code-block" style={{ maxHeight: 300, overflow: "auto" }}>
        {test.content}
      </div>
    </div>
  );
}

// ─── Main App ─────────────────────────────────────────────────────────────────

export default function App() {
  const [filename, setFilename]     = useState("app.py");
  const [language, setLanguage]     = useState("python");
  const [code, setCode]             = useState(SAMPLE_CODE);
  const [status, setStatus]         = useState("idle");   // idle | running | complete | failed
  const [reviewId, setReviewId]     = useState(null);
  const [events, setEvents]         = useState([]);
  const [report, setReport]         = useState(null);
  const [activeTab, setActiveTab]   = useState("security");
  const [statusMsg, setStatusMsg]   = useState("Ready to review");
  const pollRef                     = useRef(null);   // pending poll timer
  const activeRef                   = useRef(null);   // id of the review being followed
  const logRef                      = useRef(null);

  // Auto-scroll event log
  useEffect(() => {
    if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [events]);

  // Stop polling on unmount
  useEffect(() => () => stopPolling(), []);

  function stopPolling() {
    activeRef.current = null;
    if (pollRef.current) { clearTimeout(pollRef.current); pollRef.current = null; }
  }

  async function errorText(res) {
    try {
      const body = await res.json();
      const detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
      return `HTTP ${res.status}: ${(detail || "").slice(0, 200)}`;
    } catch {
      return `HTTP ${res.status}`;
    }
  }

  async function loadResults(id) {
    const rr = await fetch(`${API_BASE}/results/${id}`);
    if (!rr.ok) throw new Error(await errorText(rr));
    const data = await rr.json();
    setReport(data);
    setStatus("complete");
    setStatusMsg(`Complete — ${(data.verdict || "done").replace("_", " ")}`);
  }

  // Progress events are published by the server as each pipeline stage finishes.
  async function pollStatus(id, seen = 0, failures = 0) {
    if (activeRef.current !== id) return;
    try {
      const res = await fetch(`${API_BASE}/status/${id}`);
      if (!res.ok) throw new Error(await errorText(res));
      const data = await res.json();
      if (activeRef.current !== id) return;

      const fresh = (data.events || []).slice(seen);
      if (fresh.length) {
        setEvents(ev => [...ev, ...fresh]);
        const last = fresh[fresh.length - 1];
        setStatusMsg(`${last.agent}: ${last.message}`);
      }
      if (data.status === "complete") { await loadResults(id); return; }
      if (data.status === "failed") {
        setStatus("failed");
        setStatusMsg(`Review failed: ${data.error || "see server logs"}`);
        return;
      }
      pollRef.current = setTimeout(() => pollStatus(id, seen + fresh.length), 1000);
    } catch (err) {
      if (activeRef.current !== id) return;
      if (failures >= 3) {
        setStatus("failed");
        setStatusMsg(`Connection problem — is the server running? (${err.message})`);
        return;
      }
      pollRef.current = setTimeout(() => pollStatus(id, seen, failures + 1), 2000);
    }
  }

  async function startReview() {
    if (!code.trim()) return;

    setStatus("running");
    setReport(null);
    setEvents([]);
    setStatusMsg("Queueing review…");

    try {
      const res = await fetch(`${API_BASE}/review`, {
        method:  "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          files: [{ filename, language, content: code, patch: "", additions: 0, deletions: 0 }],
        }),
      });

      if (!res.ok) throw new Error(await errorText(res));
      const { review_id } = await res.json();
      setReviewId(review_id);
      setStatusMsg(`Running — ${review_id.slice(0, 8)}`);

      stopPolling();
      activeRef.current = review_id;
      pollStatus(review_id);

    } catch (err) {
      setStatus("failed");
      setStatusMsg(`Error: ${err.message}`);
    }
  }

  function loadSample() {
    setCode(SAMPLE_CODE);
    setFilename("app.py");
    setLanguage("python");
  }

  function reset() {
    setStatus("idle");
    setReport(null);
    setEvents([]);
    setReviewId(null);
    setStatusMsg("Ready to review");
    stopPolling();
  }

  const securityIssues = report?.security_issues || [];
  const realIssues     = securityIssues.filter(i => !i.false_positive);
  const fpIssues       = securityIssues.filter(i => i.false_positive);
  const qualityIssues  = report?.quality_issues  || [];
  const fixes          = report?.fixes            || [];
  const tests          = report?.tests            || [];
  const breakdown      = report?.severity_breakdown || {};
  const verdictCfg     = VERDICT_CONFIG[report?.verdict] || {};

  const dotClass = { idle: "dot-idle", running: "dot-running", complete: "dot-done", failed: "dot-error" }[status];

  return (
    <>
      <div className="app">

        {/* Header */}
        <div className="header">
          <div className="logo">🛡</div>
          <div className="header-text">
            <h1>CodeGuardian</h1>
            <p>autonomous code security &amp; quality review</p>
          </div>
          <span className="badge-version">v1.1.0</span>
        </div>

        {/* Input Panel */}
        <div className="panel">
          <div className="panel-title">Code to Review</div>
          <div className="input-row">
            <input
              className="filename-input"
              value={filename}
              onChange={e => setFilename(e.target.value)}
              aria-label="File name"
              placeholder="filename e.g. app.py"
            />
            <select className="lang-select" aria-label="Language (used only when the file name has no known extension)" value={language} onChange={e => setLanguage(e.target.value)}>
              <option value="python">Python</option>
              <option value="javascript">JavaScript</option>
              <option value="typescript">TypeScript</option>
              <option value="jsx">JSX</option>
              <option value="tsx">TSX</option>
            </select>
          </div>
          <textarea
            className="code-editor"
            value={code}
            onChange={e => setCode(e.target.value)}
            aria-label="Code to review"
            placeholder="Paste your code here…"
            spellCheck={false}
          />
          <div className="btn-row">
            <button
              className="btn btn-primary"
              onClick={startReview}
              disabled={status === "running" || !code.trim()}
            >
              {status === "running" ? "⟳ Reviewing…" : "▶ Run Review"}
            </button>
            <button className="btn btn-ghost" onClick={loadSample}>Load Sample</button>
            {status !== "idle" && (
              <button className="btn btn-ghost" onClick={reset}>Reset</button>
            )}
          </div>
        </div>

        {/* Status bar */}
        <div className="status-bar" role="status" aria-live="polite">
          <div className={`status-dot ${dotClass}`} />
          <span>{statusMsg}</span>
          {reviewId && (
            <span style={{ marginLeft: "auto", opacity: 0.4, fontFamily: "var(--mono)", fontSize: 11 }}>
              {reviewId.slice(0, 8)}
            </span>
          )}
        </div>

        {/* Event log */}
        {events.length > 0 && (
          <div className="panel" style={{ padding: "16px 20px" }}>
            <div className="panel-title">Agent log</div>
            <div className="event-log" ref={logRef} role="log" aria-label="Agent log">
              {events.map((ev, i) => (
                <div className="event-item" key={i}>
                  <span className="event-agent">[{ev.agent}]</span>
                  <span>{ev.message}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Results */}
        {report && (
          <>
            {/* Verdict banner */}
            <div className={`verdict-banner ${verdictCfg.cls}`}>
              <div className="verdict-icon">{verdictCfg.icon}</div>
              <div>
                <div className="verdict-label">Verdict</div>
                <div className="verdict-title">{verdictCfg.label}</div>
                <div className="verdict-summary">{report.summary}</div>
              </div>
            </div>

            {/* Coverage notes: what the reader must know to trust (or distrust) this result */}
            {(report.warnings || []).length > 0 && (
              <div className="notes-panel">
                <h2>Review coverage notes</h2>
                <ul>
                  {report.warnings.map((w, i) => <li key={i}>{w}</li>)}
                </ul>
              </div>
            )}

            {report.pdf_path && reviewId && (
              <div className="report-actions">
                <a className="btn btn-ghost btn-link" href={`${API_BASE}/results/${reviewId}/pdf`} download>
                  ⬇ PDF report
                </a>
              </div>
            )}

            {/* Severity breakdown */}
            <div className="sev-grid">
              {[
                { key: "critical", label: "Critical" },
                { key: "high",     label: "High"     },
                { key: "medium",   label: "Medium"   },
                { key: "low",      label: "Low"       },
              ].map(({ key, label }) => (
                <div className="sev-card" key={key}>
                  <div className={`sev-count ${SEV_COLOR[key]}`}>{breakdown[key] ?? 0}</div>
                  <div className="sev-label">{label}</div>
                </div>
              ))}
            </div>

            {/* Tabs */}
            <div className="tabs" role="tablist">
              {[
                { key: "security", label: "Security",   count: realIssues.length  },
                { key: "quality",  label: "Quality",    count: qualityIssues.length },
                { key: "fixes",    label: "Fixes",      count: fixes.length       },
                { key: "tests",    label: "Tests",      count: tests.length       },
                { key: "fp",       label: "Dismissed",  count: fpIssues.length    },
              ].map(t => (
                <button
                  key={t.key}
                  role="tab"
                  aria-selected={activeTab === t.key}
                  className={`tab ${activeTab === t.key ? "active" : ""}`}
                  onClick={() => setActiveTab(t.key)}
                >
                  {t.label}
                  <span className="tab-count">{t.count}</span>
                </button>
              ))}
            </div>

            {/* Tab content */}
            {activeTab === "security" && (
              realIssues.length
                ? realIssues.map(i => <IssueItem key={i.id} issue={i} />)
                : report.verdict === "incomplete"
                  ? <div className="notice">No issues were reported, but this review was incomplete — see the coverage notes above. This is not a clean result.</div>
                  : <div className="empty">✅ No security issues found</div>
            )}

            {activeTab === "quality" && (
              qualityIssues.length
                ? qualityIssues.map(i => <IssueItem key={i.id} issue={i} />)
                : <div className="empty">✅ No quality issues found</div>
            )}

            {activeTab === "fixes" && (
              fixes.length
                ? fixes.map(f => <FixCard key={f.issue_id} fix={f} />)
                : <div className="empty">No fixes generated</div>
            )}

            {activeTab === "tests" && (
              tests.length
                ? tests.map(t => <TestCard key={t.filename} test={t} />)
                : <div className="empty">No tests generated</div>
            )}

            {activeTab === "fp" && (
              fpIssues.length
                ? fpIssues.map(i => <IssueItem key={i.id} issue={i} />)
                : <div className="empty">No false positives dismissed</div>
            )}
          </>
        )}

      </div>
    </>
  );
}