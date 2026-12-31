from tools.quality_analyzer import _ast_checks


def _deep_nesting(src):
    return [i for i in _ast_checks(src, "a.py") if i["category"] == "Deep Nesting"]


def test_flat_elif_chain_is_not_deep_nesting():
    src = "def f(x):\n    if x == 1: return 1\n"
    src += "".join(f"    elif x == {k}: return {k}\n" for k in range(2, 9))
    src += "    else: return 0\n"
    assert _deep_nesting(src) == []


def test_really_nested_ifs_are_flagged():
    src = "def g(x):\n" + "".join("    " * (i + 1) + "if x:\n" for i in range(6)) + "    " * 7 + "return 1\n"
    found = _deep_nesting(src)
    assert len(found) == 1 and "depth 6" in found[0]["description"]


def test_else_block_counts_as_one_level():
    src = "def h(x):\n    if x:\n        pass\n    else:\n        if x:\n            pass\n"
    assert _deep_nesting(src) == []         # depth 2 only
