import json

from agents import test_writer_agent as tw
from tests.fakes import FakeLLM, install_fake_llm

FUNCS = [{"name": "load", "start_line": 3, "end_line": 4, "source": "def load(d):\n    return d"}]


def test_extract_code_prefers_fenced_block():
    assert tw._extract_code("blah\n```python\nx = 1\n```\nbye") == "x = 1"
    assert tw._extract_code("x = 1") == "x = 1"
    assert tw._extract_code(None) == "" and tw._extract_code("") == ""


def test_valid_python_is_returned_with_covered_functions(monkeypatch):
    install_fake_llm(monkeypatch, FakeLLM(raw="```python\nfrom m import load\n\ndef test_load():\n    assert load(1) == 1\n```"))
    t = tw._generate_tests("pkg/m.py", FUNCS, [], [])
    assert t["filename"] == "test_m.py" and t["framework"] == "pytest" and t["covers"] == ["load"]


def test_invalid_python_is_discarded_with_warning(monkeypatch):
    install_fake_llm(monkeypatch, FakeLLM(raw="```python\ndef broken(:\n```"))
    notes: list[str] = []
    assert tw._generate_tests("m.py", FUNCS, [], notes) is None
    assert any("not valid Python" in n for n in notes)


def test_prompt_does_not_claim_fixes_were_applied(monkeypatch):
    llm = install_fake_llm(monkeypatch, FakeLLM(raw="```python\nx=1\n```"))
    tw._generate_tests("m.py", FUNCS, [{"filename": "m.py", "line": 4, "category": "Pickle"}], [])
    p = llm.prompts[0]
    assert "have NOT been applied" in p and "xfail" in p and "were applied" not in p


def test_only_python_files_get_tests_and_others_are_reported(monkeypatch):
    install_fake_llm(monkeypatch)
    state = {"parsed_files": [
        {"filename": "m.py", "language": "python", "content": "def load(d):\n    return d\n", "functions": FUNCS},
        {"filename": "app.js", "language": "javascript", "content": "function a(){}", "functions": []},
    ], "security_issues": []}
    out = tw.run(state)
    assert [t["filename"] for t in out["tests"]] == ["test_m.py"]
    assert any("Python files only" in w for w in out["warnings"])


def test_no_key_skips_with_warning():
    out = tw.run({"parsed_files": [{"filename": "m.py", "language": "python", "content": "x", "functions": FUNCS}],
                  "security_issues": []})
    assert out["tests"] == [] and any("GROQ_API_KEY" in w for w in out["warnings"])
