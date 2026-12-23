"""Runtime and AI scanners. Each needs context a plain repo scan may lack
(a running API, an LLM key, cloud or cluster credentials); without it the
scanner is recorded as skipped with the reason, never silently empty.
"""

from __future__ import annotations

import logging

from scanners.garak_scanner import GarakScanner
from scanners.kube_bench_scanner import KubeBenchScanner
from scanners.kube_hunter_scanner import KubeHunterScanner
from scanners.promptfoo_scanner import PromptfooScanner
from scanners.prowler_scanner import ProwlerScanner
from scanners.schemathesis_scanner import SchemathesisScanner

from . import ai_runners
from .spec import ScannerSpec, instance_available
from .tracking import ScanContext

logger = logging.getLogger(__name__)

LLM_KEY_NAMES = ("openai_api_key", "anthropic_api_key", "gemini_api_key")


def has_llm_key(ctx: ScanContext) -> bool:
    return any(ctx.api_keys.get(k) for k in LLM_KEY_NAMES)


def _needs_base_url(ctx: ScanContext) -> str | None:
    return None if ctx.settings.schemathesis_base_url else "no base_url configured"


def _needs_llm_key(ctx: ScanContext) -> str | None:
    return None if has_llm_key(ctx) else "no LLM API key configured"


def _needs_llm(ctx: ScanContext) -> str | None:
    return None if ctx.custom_llm else _needs_llm_key(ctx)


def _schemathesis(ctx: ScanContext):
    return SchemathesisScanner().scan(ctx.repo_path, base_url=ctx.settings.schemathesis_base_url)


def _garak(ctx: ScanContext):
    # garak reads the OpenAI key from its environment. Give it to that child
    # process only: setting os.environ would hand it to every other tenant.
    key = ctx.api_keys.get("openai_api_key")
    return GarakScanner().scan(
        model_type=ctx.settings.garak_model_type,
        model_name=ctx.settings.garak_model_name,
        env={"OPENAI_API_KEY": key} if key else None,
    )


RUNTIME_SCANNERS: tuple[ScannerSpec, ...] = (
    ScannerSpec(
        "schemathesis",
        "enable_schemathesis",
        _schemathesis,
        timeout=None,
        available=instance_available(SchemathesisScanner),
        precondition=_needs_base_url,
    ),
    ScannerSpec(
        "garak",
        "enable_garak",
        _garak,
        timeout=None,
        available=instance_available(GarakScanner),
        precondition=_needs_llm_key,
    ),
    ScannerSpec(
        "promptfoo",
        "enable_promptfoo",
        lambda ctx: PromptfooScanner().scan(ctx.repo_path),
        timeout=None,
        available=instance_available(PromptfooScanner),
    ),
    ScannerSpec(
        "prowler",
        "enable_prowler",
        lambda ctx: ProwlerScanner().scan(provider=ctx.settings.prowler_provider),
        timeout=None,
        available=instance_available(ProwlerScanner),
    ),
    ScannerSpec(
        "kube_bench",
        "enable_kube_bench",
        lambda ctx: KubeBenchScanner().scan(targets=ctx.settings.kube_bench_targets),
        timeout=None,
        available=instance_available(KubeBenchScanner),
    ),
    ScannerSpec(
        "kube_hunter",
        "enable_kube_hunter",
        lambda ctx: KubeHunterScanner().scan(remote=ctx.settings.kube_hunter_remote),
        timeout=None,
        available=instance_available(KubeHunterScanner),
    ),
)

AI_SCANNERS: tuple[ScannerSpec, ...] = (
    ScannerSpec(
        "business_logic",
        "enable_business_logic_scanner",
        ai_runners.business_logic,
        timeout=None,
        available=ai_runners.flow_analyzer_available,
    ),
    ScannerSpec(
        "llm_security",
        "enable_llm_security_scanner",
        ai_runners.llm_security,
        timeout=None,
        precondition=_needs_llm,
    ),
    ScannerSpec("auth_scanner", "enable_auth_scanner", ai_runners.auth_scanner, timeout=None),
)
