"""Runners for the in-house analysis engines (business logic, LLM, auth).

They raise on failure; the tracked runner records the error.
"""

from __future__ import annotations

import logging

from .tracking import ScanContext

logger = logging.getLogger(__name__)

_PROVIDER_KEYS = {"openai": "openai_api_key", "anthropic": "anthropic_api_key", "gemini": "gemini_api_key"}


def flow_analyzer_available() -> bool:
    try:
        from engines.logic.flow_analyzer import FlowAnalyzer  # noqa: F401
        from engines.logic.rule_engine import LogicRuleEngine  # noqa: F401
    except ImportError as exc:
        logger.warning("Business logic analyzer unavailable: %s", exc)
        return False
    return True


async def business_logic(ctx: ScanContext) -> list:
    from engines.logic.flow_analyzer import FlowAnalyzer
    from engines.logic.rule_engine import LogicRuleEngine

    flow_graph = await FlowAnalyzer().analyze_repository(ctx.repo_path)
    if not flow_graph:
        return []
    return await LogicRuleEngine().analyze_flow_graph(flow_graph, ctx.repo_path) or []


async def llm_security(ctx: ScanContext) -> list:
    from engines.llm_security.adversarial_tester import AdversarialTester
    from engines.llm_security.payload_generator import AdversarialPayloadGenerator
    from engines.llm_security.surface_discovery import LLMSurfaceDiscovery

    endpoints = await LLMSurfaceDiscovery().discover_llm_usage(ctx.repo_path)
    if not endpoints:
        logger.info("LLM security: no LLM endpoints detected")
        return []
    payloads = await AdversarialPayloadGenerator().generate_all_payloads()
    keys = {p: ctx.api_keys[k] for p, k in _PROVIDER_KEYS.items() if ctx.api_keys.get(k)}
    sample_size = 5 if getattr(ctx.repo_stats, "is_large_repo", False) else 10
    tester = AdversarialTester(api_keys=keys)
    return await tester.test_endpoints(endpoints, payloads, sample_size=sample_size) or []


async def auth_scanner(ctx: ScanContext) -> list:
    from engines.auth_scanner.static_analyzer import AuthStaticAnalyzer

    return await AuthStaticAnalyzer().analyze_repository(ctx.repo_path) or []
