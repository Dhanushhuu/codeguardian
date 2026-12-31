import pytest

from graph.state import Severity
from tools.llm_utils import (
    as_int, as_list, as_severity, as_str, code_for_prompt, parse_json_object, wrap_code,
)


@pytest.mark.parametrize("text,expected", [
    ('{"a": 1}', {"a": 1}),
    ('```json\n{"a": 1}\n```', {"a": 1}),
    ('Sure! Here you go:\n{"a": 1}\nHope that helps', {"a": 1}),
])
def test_parse_json_object_accepts_common_shapes(text, expected):
    assert parse_json_object(text) == expected


@pytest.mark.parametrize("text", ["", "   ", "not json", "[1, 2]", "42", None, 7, '{"a": '])
def test_parse_json_object_never_raises_and_rejects_non_objects(text):
    assert parse_json_object(text) is None


def test_coercion_helpers_are_total():
    assert as_int("42") == 42 and as_int("N/A", 5) == 5 and as_int(None, 3) == 3 and as_int(True, 9) == 9
    assert as_str(None, "d") == "d" and as_str(5) == "5"
    assert as_list({"a": 1}) == [] and as_list([1]) == [1]
    assert as_severity("HIGH") == Severity.HIGH and as_severity(None) == Severity.MEDIUM
    assert as_severity({"x": 1}, Severity.LOW) == Severity.LOW


def test_small_file_sent_whole_with_line_numbers():
    text, truncated = code_for_prompt("a\nb\nc")
    assert not truncated and "   2| b" in text


def test_large_file_is_windowed_around_findings_not_cut_at_head():
    content = "\n".join(f"line{i}" for i in range(1, 2001))
    text, truncated = code_for_prompt(content, focus_lines=[1500], radius=3, max_chars=400)
    assert truncated
    assert "line1500" in text and "line1497" in text and "line1503" in text
    assert "line1\n" not in text and "line1000" not in text


def test_wrap_code_delimits_untrusted_text():
    assert wrap_code("x").startswith("<<<CODE_START") and wrap_code("x").endswith("CODE_END>>>")
