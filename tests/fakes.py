"""A fake LLM that answers according to which agent is asking (decided from the prompt)."""
from __future__ import annotations

import json
from types import SimpleNamespace


class FakeLLM:
    def __init__(self, mark_all_false_positive: bool = False, raw: str | None = None):
        self.mark_all_fp = mark_all_false_positive
        self.raw = raw                       # force one literal reply for every call
        self.prompts: list[str] = []

    def invoke(self, messages):
        prompt = messages[-1].content
        self.prompts.append(prompt)
        if self.raw is not None:
            return SimpleNamespace(content=self.raw)

        if "reviewing static analysis findings" in prompt:            # security triage
            n = prompt.count("\n[") 
            reviewed = [
                {"index": i, "false_positive": self.mark_all_fp, "fp_reason": "looks safe",
                 "exploitation_context": "An attacker could abuse this."}
                for i in range(1, 60)
            ]
            return SimpleNamespace(content=json.dumps({"reviewed": reviewed, "additional_issues": []}))

        if "code quality review" in prompt:                           # quality
            return SimpleNamespace(content=json.dumps({"issues": [
                {"line": 1, "severity": "low", "category": "Naming", "description": "Pick clearer names."}
            ]}))

        if "fixing a code vulnerability" in prompt:                   # fix agent
            return SimpleNamespace(content=json.dumps({
                "description": "Use a safe API", "original": "pickle.loads(data)",
                "fixed": "json.loads(data)", "explanation": "json cannot execute code",
            }))

        if "writing pytest tests" in prompt:                          # test writer
            return SimpleNamespace(content="```python\nimport pytest\n\ndef test_placeholder():\n    assert True\n```")

        return SimpleNamespace(content="{}")


def install_fake_llm(monkeypatch, llm: FakeLLM | None = None) -> FakeLLM:
    """Routes every agent's LLM to ``llm`` and pretends a key is configured."""
    llm = llm or FakeLLM()
    monkeypatch.setenv("GROQ_API_KEY", "test-key-not-real")
    for module in ("agents.security_agent", "agents.quality_agent",
                   "agents.fix_agent", "agents.test_writer_agent"):
        monkeypatch.setattr(f"{module}._get_llm", lambda llm=llm: llm)
    return llm
