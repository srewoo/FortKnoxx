"""Unified Multi-Provider LLM Router with ordered failover.

Supports OpenAI-compatible endpoints (OpenAI, OpenRouter, LiteLLM, LM Studio,
Ollama) as well as Anthropic and Gemini.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

import httpx

logger = logging.getLogger(__name__)

_OPENAI_COMPAT_URLS: dict[str, str] = {
    "openai": "https://api.openai.com/v1",
    "openrouter": "https://openrouter.ai/api/v1",
    "litellm": "http://localhost:4000/v1",
    "lmstudio": "http://localhost:1234/v1",
    "ollama": "http://localhost:11434/v1",
    "groq": "https://api.groq.com/openai/v1",
}


@dataclass(frozen=True)
class ProviderSpec:
    name: str
    model: str
    api_key: str = ""
    base_url: str | None = None


@dataclass
class MultiProviderRouter:
    """Routes LLM `generate()` calls across configured providers with failover."""

    providers: list[ProviderSpec] = field(default_factory=list)
    timeout_s: float = 30.0

    async def generate(
        self,
        *,
        prompt: str,
        system_prompt: str = "",
        provider: str | None = None,
        model: str | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> str:
        candidates = self._select_candidates(provider)
        if not candidates:
            raise RuntimeError("No LLM providers configured in MultiProviderRouter")

        last_exc: Exception | None = None
        owns = http_client is None
        client = http_client or httpx.AsyncClient(timeout=self.timeout_s)
        try:
            for spec in candidates:
                chosen_model = model if (provider and spec.name == provider and model) else spec.model
                try:
                    return await self._call_provider(client, spec, chosen_model, prompt, system_prompt)
                except Exception as exc:  # noqa: BLE001
                    logger.warning("LLM provider %s failed, trying next: %s", spec.name, exc)
                    last_exc = exc
        finally:
            if owns:
                await client.aclose()

        raise RuntimeError(f"All LLM providers failed: {last_exc}")

    def _select_candidates(self, preferred: str | None) -> list[ProviderSpec]:
        if not preferred:
            return list(self.providers)
        pref = preferred.lower()
        primary = [p for p in self.providers if p.name.lower() == pref]
        fallbacks = [p for p in self.providers if p.name.lower() != pref]
        return primary + fallbacks

    async def _call_provider(
        self,
        client: httpx.AsyncClient,
        spec: ProviderSpec,
        model: str,
        prompt: str,
        system_prompt: str,
    ) -> str:
        name = spec.name.lower()
        if name in _OPENAI_COMPAT_URLS or spec.base_url:
            base = (spec.base_url or _OPENAI_COMPAT_URLS[name]).rstrip("/")
            headers: dict[str, str] = {"Content-Type": "application/json"}
            if spec.api_key:
                headers["Authorization"] = f"Bearer {spec.api_key}"
            messages: list[dict[str, str]] = []
            if system_prompt:
                messages.append({"role": "system", "content": system_prompt})
            messages.append({"role": "user", "content": prompt})
            resp = await client.post(
                f"{base}/chat/completions",
                headers=headers,
                json={"model": model, "messages": messages, "temperature": 0.1},
            )
            resp.raise_for_status()
            data: dict[str, Any] = resp.json()
            return data["choices"][0]["message"]["content"]

        if name == "anthropic":
            resp = await client.post(
                "https://api.anthropic.com/v1/messages",
                headers={
                    "x-api-key": spec.api_key,
                    "anthropic-version": "2023-06-01",
                    "Content-Type": "application/json",
                },
                json={
                    "model": model,
                    "max_tokens": 1024,
                    "system": system_prompt,
                    "messages": [{"role": "user", "content": prompt}],
                },
            )
            resp.raise_for_status()
            return resp.json()["content"][0]["text"]

        raise ValueError(f"Unsupported provider: {spec.name}")
