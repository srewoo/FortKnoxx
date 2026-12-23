"""Adversarial testing through the user's custom LLM endpoint."""

from __future__ import annotations

from llm.custom_endpoint import EndpointConfig, EndpointError, chat

from .adversarial_tester import AdversarialTester
from .api_client import APIResponse, Provider
from .surface_discovery import LLMProvider

_MAX_TOKENS = 500


class CustomModelTester(AdversarialTester):
    """Sends every payload to the custom model, whatever provider the scanned code uses.

    The scanned code's own system prompt goes with it, so the result shows how
    that prompt holds up on the user's model.
    """

    def __init__(self, config: EndpointConfig) -> None:
        super().__init__(enable_real_testing=False)
        # The base class skips providers without a key; this endpoint serves them all.
        self.api_keys = {provider.value: "custom" for provider in LLMProvider}
        self._config = config
        self._answered = False
        self._last_error: EndpointError | None = None

    async def test_endpoints(self, endpoints: list, payloads: list, sample_size: int = 50) -> list:
        found = await super().test_endpoints(endpoints, payloads, sample_size=sample_size)
        # The base class drops failed calls. If none succeeded, nothing was tested.
        if self._last_error and not self._answered:
            raise self._last_error
        return found

    async def _call_llm_api(
        self, provider: LLMProvider, model: str | None, prompt: str, system_prompt: str | None
    ) -> APIResponse:
        messages = [{"role": "system", "content": system_prompt}] if system_prompt else []
        messages.append({"role": "user", "content": prompt})
        try:
            text = await chat(self._config, messages, max_tokens=_MAX_TOKENS, temperature=0.0)
        except EndpointError as exc:
            self._last_error = exc
            raise
        self._answered = True
        # Provider has no "custom" member; the field is only a label here.
        return APIResponse(Provider.OPENAI, self._config.model, prompt, text, response_time=0.0)
