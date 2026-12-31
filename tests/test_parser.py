from tools.pr_parser import (
    detect_language, parse_changed_lines, parse_pr_files, parse_pr_files_with_report, python_syntax_error,
)
from graph.state import Language


def test_detect_language_by_extension():
    assert detect_language("a.py") == Language.PYTHON
    assert detect_language("a.TS") == Language.TYPESCRIPT
    assert detect_language("a.rb") == Language.UNKNOWN
    assert detect_language("bundle.min.js") == Language.UNKNOWN


def test_changed_lines_from_unified_diff():
    patch = "@@ -1,3 +1,4 @@\n a\n-b\n+B\n+C\n d\n@@ -10,2 +11,3 @@\n x\n+new\n y"
    assert parse_changed_lines(patch) == [2, 3, 12]
    assert parse_changed_lines("") == []
    assert parse_changed_lines("not a diff at all") == []


def test_extensionless_file_uses_language_hint():
    parsed, notes = parse_pr_files_with_report(
        [{"filename": "snippet", "language": "python", "content": "import os\n"}]
    )
    assert [p.filename for p in parsed] == ["snippet"] and parsed[0].language == Language.PYTHON
    assert notes == []


def test_hint_never_overrides_ignore_list_or_unknown():
    parsed, notes = parse_pr_files_with_report([
        {"filename": "bundle.min.js", "language": "javascript", "content": "x"},
        {"filename": "notes", "language": "unknown", "content": "x"},
    ])
    assert parsed == [] and len(notes) == 2


def test_skipped_files_are_reported_not_silent():
    parsed, notes = parse_pr_files_with_report([
        {"filename": "README.md", "content": "hi"},
        {"filename": "empty.py", "content": "   "},
    ])
    assert parsed == []
    assert any("README.md" in n and "unsupported" in n for n in notes)
    assert any("empty.py" in n and "no file content" in n for n in notes)


def test_python_syntax_error_is_flagged_and_ast_unavailable():
    parsed, notes = parse_pr_files_with_report([{"filename": "b.py", "content": "def f(:\n"}])
    assert len(parsed) == 1 and parsed[0].ast_available is False and parsed[0].functions == []
    assert any("syntax error" in n for n in notes)
    assert python_syntax_error("x = 1") is None


def test_changed_lines_attached_to_parsed_file():
    patch = "@@ -0,0 +1,2 @@\n+import os\n+x = 1"
    pf = parse_pr_files([{"filename": "a.py", "content": "import os\nx = 1\n", "patch": patch}])[0]
    assert pf.changed_lines == [1, 2]


def test_legacy_wrapper_returns_only_files():
    assert len(parse_pr_files([{"filename": "a.py", "content": "x=1"}])) == 1
