import pytest

from tools import codebert_classifier as cb

FUNC = lambda body, start=10: [{"name": "g", "start_line": start, "source": body}]


@pytest.mark.parametrize("src", [
    "def f(x):\n    return ast.literal_eval(x)\n",       # safe API whose name contains 'eval('
    "def f(m):\n    m.eval()\n",                          # torch-style method
    "def f(x):\n    # eval(x) is dangerous\n    return 1\n",   # comment only
    "def f(cur):\n    cur.execute_script('x')\n",
])
def test_no_false_positive_on_safe_code(src):
    assert cb._heuristic_score(src)[0] < cb._VULN_THRESHOLD


def test_real_eval_is_flagged_with_correct_line():
    src = "def g(x):\n    y = 1\n    return eval(x)\n"
    found = cb.heuristic_findings("a.py", FUNC(src, start=10))
    assert [(i["line"], i["category"], i["source"]) for i in found] == [(12, "Arbitrary Code Execution", "heuristic")]
    assert found[0]["severity"].value == "low"          # experimental layer is informational only
    assert found[0]["code_snippet"] == "return eval(x)"


def test_low_confidence_pattern_never_reported():
    assert cb.heuristic_findings("a.py", FUNC("def g():\n    return input()\n")) == []


def test_codebert_layer_silent_unless_enabled():
    assert cb.classify_functions("a.py", FUNC("def g(x):\n    return eval(x)\n")) == []


def test_codebert_requested_but_unavailable_is_reported_not_faked(monkeypatch, tmp_path):
    monkeypatch.setenv("USE_FINETUNED_MODEL", "true")
    monkeypatch.setenv("CODEBERT_MODEL_PATH", str(tmp_path / "missing"))
    monkeypatch.setattr(cb, "_load_attempted", False)
    monkeypatch.setattr(cb, "_load_error", None)
    problems: list[str] = []
    assert cb.classify_functions("a.py", FUNC("def g(x):\n    return eval(x)\n"), problems) == []
    assert problems and "model directory not found" in problems[0]


def test_heuristic_layer_is_opt_in(monkeypatch):
    assert cb.heuristic_enabled() is False
    monkeypatch.setenv("ENABLE_HEURISTIC_SCANNER", "true")
    assert cb.heuristic_enabled() is True
