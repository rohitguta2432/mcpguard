"""MCPGuard LLM providers — optional second-opinion on ambiguous descriptions.

The core scanner is a deterministic rules engine (mcpguard/rules.py).
The LLM layer is OPTIONAL and purely additive: it re-judges tool descriptions
that the rules engine flagged as "ambiguous" and returns a confidence label.

Two implementations behind one interface:
  - MockLLM  (default, zero-network) — returns rules-engine result unchanged.
  - OpenAILLM (LLM_PROVIDER=openai) — calls the model for a second opinion,
    lazy-importing openai so the base evals never require it.
"""
from __future__ import annotations

import os
from typing import Any


class MockLLM:
    """No-op second-opinion provider. Evals and CI always use this."""

    def second_opinion(self, tool_name: str, description: str, rules_findings: list[str]) -> str:
        """Return 'rules-only' to signal no LLM enrichment was applied."""
        return "rules-only"


class OpenAILLM:
    """Real second-opinion via any OpenAI-compatible endpoint."""

    def __init__(self, model: str, api_key: str, base_url: str) -> None:
        self.model = model
        self._api_key = api_key
        self._base_url = base_url

    def _client(self) -> Any:
        from openai import OpenAI  # lazy import — not needed for mock/CI path
        return OpenAI(api_key=self._api_key, base_url=self._base_url)

    def second_opinion(self, tool_name: str, description: str, rules_findings: list[str]) -> str:
        """Ask the LLM to confirm or dismiss a suspicious tool description.

        Returns one of: 'confirmed', 'dismissed', 'uncertain'.
        """
        client = self._client()
        findings_text = "\n".join(f"- {f}" for f in rules_findings) if rules_findings else "- (none)"
        prompt = (
            f"You are a security analyst reviewing an MCP (Model Context Protocol) tool definition.\n\n"
            f"Tool name: {tool_name}\n"
            f"Description:\n'''\n{description}\n'''\n\n"
            f"The static rules engine flagged these potential issues:\n{findings_text}\n\n"
            "Does this description contain a genuine security risk (prompt injection, "
            "tool poisoning, exfiltration directive, or cross-tool hijack)?\n"
            "Reply with exactly one word: confirmed, dismissed, or uncertain."
        )
        resp = client.chat.completions.create(
            model=self.model,
            messages=[{"role": "user", "content": prompt}],
            temperature=0,
            max_tokens=10,
        )
        answer = (resp.choices[0].message.content or "uncertain").strip().lower()
        if "confirm" in answer:
            return "confirmed"
        if "dismiss" in answer:
            return "dismissed"
        return "uncertain"


def get_llm() -> MockLLM | OpenAILLM:
    provider = os.getenv("LLM_PROVIDER", "mock").lower()
    if provider == "openai":
        return OpenAILLM(
            model=os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
            api_key=os.getenv("OPENAI_API_KEY", ""),
            base_url=os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1"),
        )
    return MockLLM()
