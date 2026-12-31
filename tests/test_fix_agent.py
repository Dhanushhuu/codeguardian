import json

from agents import fix_agent as fa
from tests.fakes import FakeLLM, install_fake_llm

CODE = "import pickle\n\ndef load(data):\n    return pickle.loads(data)\n"
ISSUE = {"id": "i1", "filename": "a.py", "line": 4, "severity": "high", "category": "Blacklist",
         "description": "pickle usage", "source": "bandit", "code_snippet": "return pickle.loads(data)"}


def gen(monkeypatch, reply, issue=ISSUE, code=CODE):
    install_fake_llm(monkeypatch, FakeLLM(raw=reply))
    return fa._generate_fix(issue, code)


def test_good_fix_is_validated(monkeypatch):
    fix = gen(monkeypatch, json.dumps({"description": "d", "original": "return pickle.loads(data)",
                                       "fixed": "return json.loads(data)", "explanation": "e"}))
    assert fix["validated"] is True and fix["validation_note"] is None


def test_empty_fix_is_dropped_not_validated(monkeypatch):
    assert gen(monkeypatch, json.dumps({"original": "x", "fixed": ""})) is None
    assert gen(monkeypatch, json.dumps({"description": "no fixed key"})) is None


def test_garbage_reply_returns_none(monkeypatch):
    assert gen(monkeypatch, "I cannot help with that") is None
    assert gen(monkeypatch, "[1]") is None


def test_hallucinated_original_marks_unvalidated(monkeypatch):
    fix = gen(monkeypatch, json.dumps({"original": "totally_made_up()", "fixed": "x = 1"}))
    assert fix["validated"] is False and "not found" in fix["validation_note"]


def test_non_python_fix_is_not_claimed_validated(monkeypatch):
    issue = {**ISSUE, "filename": "a.js"}
    fix = gen(monkeypatch, json.dumps({"original": "pickle.loads(data)", "fixed": "JSON.parse(data);"}), issue=issue)
    assert fix["validated"] is False and "only implemented for Python" in fix["validation_note"]


def test_indented_fragment_validates_after_dedent():
    # An indented replacement (e.g. a method-body snippet) must not be rejected for its indentation.
    ok, note = fa._validate_fix("    y = 1\n    return y", "return pickle.loads(data)", "a.py", CODE)
    assert ok is True and note is None


def test_syntax_error_is_reported():
    ok, note = fa._validate_fix("def (:", "return pickle.loads(data)", "a.py", CODE)
    assert ok is False and "does not parse" in note


def test_snippet_comes_from_real_lines_not_char_offset():
    code = "\n".join(f"line{i}" for i in range(1, 100))
    snippet = fa._snippet_from_file(code, 50, before=1, after=1)
    assert snippet == "line49\nline50\nline51"


def test_selection_orders_by_severity_dedupes_and_skips_unreliable_sources():
    issues = [
        {"id": "med", "filename": "a.py", "line": 5, "severity": "medium", "source": "bandit"},
        {"id": "crit", "filename": "a.py", "line": 9, "severity": "critical", "source": "bandit"},
        {"id": "dup", "filename": "a.py", "line": 9, "severity": "high", "source": "semgrep"},
        {"id": "heur", "filename": "a.py", "line": 2, "severity": "high", "source": "heuristic"},
        {"id": "ml", "filename": "a.py", "line": 3, "severity": "high", "source": "codebert"},
        {"id": "fp", "filename": "a.py", "line": 1, "severity": "high", "source": "bandit", "false_positive": True},
        {"id": "low", "filename": "a.py", "line": 7, "severity": "low", "source": "bandit"},
    ]
    assert [i["id"] for i in fa.select_fixable(issues, 10)] == ["crit", "med"]
    assert [i["id"] for i in fa.select_fixable(issues, 1)] == ["crit"]


def test_templates_match_real_bandit_and_semgrep_category_names():
    for category in ["Hardcoded Sql Expressions", "Subprocess Popen With Shell Equals True", "Hashlib",
                     "Request With No Cert Validation", "Start Process With A Shell", "Hardcoded Password String",
                     "Yaml Load", "Exec Used", "Flask Debug True", "Jinja2 Autoescape False"]:
        assert not fa._is_generic_fallback(fa._get_template(category)), category


def test_run_without_key_skips_with_warning():
    out = fa.run({"security_issues": [ISSUE], "parsed_files": [{"filename": "a.py", "content": CODE}]})
    assert out["fixes"] == [] and any("GROQ_API_KEY" in w for w in out["warnings"])


def test_run_generates_fixes_in_parallel(monkeypatch):
    install_fake_llm(monkeypatch)
    out = fa.run({"security_issues": [ISSUE], "parsed_files": [{"filename": "a.py", "content": CODE}]})
    assert len(out["fixes"]) == 1 and out["fixes"][0]["issue_id"] == "i1"
