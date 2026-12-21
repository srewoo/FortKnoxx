# Load environment variables FIRST before any other imports
from pathlib import Path
from dotenv import load_dotenv
ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

from fastapi import FastAPI, APIRouter, Depends, HTTPException, BackgroundTasks
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os
import logging
from pydantic import BaseModel, Field, ConfigDict, field_validator
from typing import List, Optional, Dict, Any
import uuid
from datetime import datetime, timezone
import asyncio
import json
import subprocess
import shutil
import sys
import functools
from contextlib import asynccontextmanager

# Import security scanners
from scanners.bandit_scanner import BanditScanner
from scanners.trufflehog_scanner import TruffleHogScanner
from scanners.grype_scanner import GrypeScanner
from scanners.kics_scanner import KICSScanner
from scanners.kubescape_scanner import KubescapeScanner
from scanners.agent_skill_scanner import AgentSkillScanner
from scanners.ci_workflow_scanner import CIWorkflowScanner
from scanners.dependency_confusion_scanner import DependencyConfusionScanner
from scanners.eslint_scanner import ESLintSecurityScanner
from scanners.codeql_scanner import CodeQLScanner
from scanners import brakeman_scanner
from scanners import njsscan_scanner
from scanners import nuclei_scanner

# Import enhanced scanners (High Value Additions)
from scanners import snyk_scanner
from scanners import gosec_scanner
# DISABLED: Rust-specific, not needed for most projects
# from scanners import cargo_audit_scanner
from scanners import spotbugs_scanner
from scanners import pyre_scanner
from scanners import zap_scanner  # Static web security scanner
from scanners import zap_dast_scanner  # Dynamic DAST scanner (Docker-based)
from scanners import api_fuzzer_scanner  # Dedicated API security fuzzer
from scanners import horusec_scanner

# Extended-coverage runtime scanners (DEEP tier; need external context)
from scanners.schemathesis_scanner import SchemathesisScanner
from scanners.garak_scanner import GarakScanner
from scanners.promptfoo_scanner import PromptfooScanner
from scanners.prowler_scanner import ProwlerScanner
from scanners.kube_bench_scanner import KubeBenchScanner
from scanners.kube_hunter_scanner import KubeHunterScanner

# Import quality scanners
from scanners.quality.pylint_scanner import PylintScanner
from scanners.quality.flake8_scanner import Flake8Scanner
from scanners.quality.radon_scanner import RadonScanner
from scanners.quality.shellcheck_scanner import ShellCheckScanner
from scanners.quality.hadolint_scanner import HadolintScanner
from scanners.quality import sqlfluff_scanner
from scanners.quality import pydeps_scanner

# Import compliance scanners
from scanners.compliance.pip_audit_scanner import PipAuditScanner
from scanners.compliance.npm_audit_scanner import NpmAuditScanner
from scanners.compliance.syft_scanner import SyftScanner

# Import context analyzer
from analysis.context_analyzer import ContextAnalyzer

# Import false positive filter
from utils.false_positive_filter import filter_false_positives, get_filter_stats

# Import scan limits for large repository handling
from utils.scan_limits import (
    ScanLimits, RepoAnalyzer, RepoStats, LLMBatcher, ScanProgress,
    get_scan_limits, run_with_timeout
)

# Import LLM orchestrator
from llm.orchestrator import LLMOrchestrator

# Import AI-powered security engines (with graceful fallback for ML components)
ML_DETECTOR_AVAILABLE = False
FLOW_ANALYZER_AVAILABLE = False
ML_COMPONENTS_AVAILABLE = False

try:
    from engines.zero_day.ml_detector import MLAnomalyDetector
    ML_DETECTOR_AVAILABLE = True
except ImportError as e:
    print(f"⚠️  Zero-Day ML Detector not available: {e}")
    MLAnomalyDetector = None

try:
    from engines.logic.flow_analyzer import FlowAnalyzer
    from engines.logic.rule_engine import LogicRuleEngine
    FLOW_ANALYZER_AVAILABLE = True
except ImportError as e:
    print(f"⚠️  Business Logic Analyzer not available: {e}")
    FlowAnalyzer = None
    LogicRuleEngine = None

# These don't require numpy/ML dependencies
from engines.llm_security.surface_discovery import LLMSurfaceDiscovery
from engines.llm_security.payload_generator import AdversarialPayloadGenerator
from engines.llm_security.adversarial_tester import AdversarialTester
from engines.auth_scanner.static_analyzer import AuthStaticAnalyzer

ML_COMPONENTS_AVAILABLE = ML_DETECTOR_AVAILABLE or FLOW_ANALYZER_AVAILABLE
if not ML_COMPONENTS_AVAILABLE:
    print("⚠️  ML/AI components unavailable. Core security scanners will still function normally.")

# Import settings manager
from settings.manager import settings_manager
from settings.git_integration import git_integration_service
from settings.models import (
    UpdateAPIKeysRequest, SettingsResponse, GitProvider,
    ConnectGitIntegrationRequest, AddRepositoryRequest, GitIntegrationStatus,
    UpdateAIScannerSettingsRequest, AIScannerSettings,
    ScannerSettings, UpdateScannerSettingsRequest
)
from secrets_vault.encryption import encryption_service

# NOTE: ROOT_DIR and load_dotenv already called at top of file (lines 1-5)

# Import scanner health utilities
from utils.scanner_health import (
    check_all_scanners, log_scanner_health_report, ScanExecutionReport,
    ScannerHealthReport
)

# MongoDB connection with validation
def get_required_env(key: str, description: str) -> str:
    """Get required environment variable with helpful error message"""
    value = os.environ.get(key)
    if not value:
        raise EnvironmentError(
            f"Required environment variable '{key}' ({description}) is not set. "
            f"Please check your .env file or environment configuration."
        )
    return value

try:
    mongo_url = get_required_env('MONGO_URL', 'MongoDB connection string')
    db_name = get_required_env('DB_NAME', 'MongoDB database name')
    client = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=5000)
    db = client[db_name]
except EnvironmentError as e:
    print(f"❌ Configuration Error: {e}")
    raise SystemExit(1)
except Exception as e:
    print(f"❌ Failed to initialize MongoDB client: {e}")
    raise SystemExit(1)

# Global scanner health report (populated at startup)
_scanner_health_report: Optional[ScannerHealthReport] = None

@asynccontextmanager
async def lifespan(app: FastAPI):
    global _scanner_health_report

    # Validate MongoDB connection before proceeding
    logger.info("Validating MongoDB connection...")
    try:
        await client.admin.command('ping')
        logger.info("✅ MongoDB connection validated successfully")
    except Exception as e:
        logger.error(f"❌ MongoDB connection failed: {e}")
        logger.error("Please check your MONGO_URL environment variable and ensure MongoDB is running")
        raise SystemExit(1)

    from engines.api_testing.indexes import ensure_api_testing_indexes
    await ensure_api_testing_indexes(db)

    # Startup: Initialize settings manager
    settings_manager.set_db(db)
    settings_manager.set_encryption(encryption_service)
    logger.info("Settings manager initialized")

    # Initialize Git integration service
    git_integration_service.set_db(db)
    git_integration_service.set_encryption(encryption_service)
    logger.info("Git integration service initialized")

    # Publish singletons to api.deps for the route modules. Done after
    # the managers are wired up but before scanner health runs so any
    # extracted health route can read state during startup probes.
    # Single shared LLM orchestrator — used by autofix, triage, and the
    # legacy fix-recommendation route.
    llm_orchestrator = LLMOrchestrator(db=db, settings_manager=settings_manager)

    api_deps.bind(
        db=db,
        client=client,
        settings_manager=settings_manager,
        git_integration_service=git_integration_service,
        encryption_service=encryption_service,
        llm_orchestrator=llm_orchestrator,
    )

    # Run scanner health check at startup
    logger.info("Running scanner health check...")
    try:
        scanner_settings = await settings_manager.get_scanner_settings()
        _scanner_health_report = await check_all_scanners(scanner_settings)
        log_scanner_health_report(_scanner_health_report)
        api_deps.bind(scanner_health_report=_scanner_health_report)

        if _scanner_health_report.unavailable_count > 0:
            logger.warning(
                f"⚠️  {_scanner_health_report.unavailable_count} scanners are unavailable. "
                "Scans will still run but may have incomplete coverage."
            )
    except Exception as e:
        logger.warning(f"Scanner health check failed: {e}")

    # Initialize GNN Model Manager (loads pre-trained model, does NOT train on startup)
    model_manager = None
    update_service = None
    try:
        from engines.zero_day.model_manager import get_model_manager, ModelManagerConfig
        model_config = ModelManagerConfig(
            enable_background_finetune=False,  # Disabled by default - opt-in only
            finetune_at_startup=False,  # Never train on startup
            collect_feedback=True,  # Collect feedback for future improvements
        )
        model_manager = await get_model_manager(model_config)
        await model_manager.initialize()
        logger.info(f"GNN Model Manager initialized: {model_manager.get_status()}")

        # Initialize Model Update Service (checks for new model versions periodically)
        from engines.zero_day.model_updater import get_update_service, UpdateConfig, UpdateSource
        update_config = UpdateConfig(
            enabled=os.environ.get('MODEL_UPDATE_ENABLED', 'false').lower() == 'true',
            source=UpdateSource.HTTP,
            source_url=os.environ.get('MODEL_UPDATE_URL', ''),
            check_interval_hours=int(os.environ.get('MODEL_UPDATE_INTERVAL_HOURS', '24')),
            notify_on_update=True,
            webhook_url=os.environ.get('MODEL_UPDATE_WEBHOOK', None),
        )
        update_service = await get_update_service(update_config)

        # Register callback to reload model after update
        async def on_model_updated(version):
            logger.info(f"Model updated to version {version.version}, reloading...")
            await model_manager.initialize()

        update_service.on_update(on_model_updated)

        # Start background update scheduler
        await update_service.start()
        logger.info(f"Model Update Service initialized: {update_service.get_status()}")

    except Exception as e:
        logger.warning(f"GNN Model Manager initialization skipped: {e}")

    # Phase 2: Postgres engine (lazy, optional).
    # `db_client.get_engine()` reads POSTGRES_DSN from env. We swallow
    # the configuration error so existing Mongo-only deployments keep
    # working — Phase 2 is opt-in until the request path actually
    # depends on Postgres tables.
    pg_engine_loaded = False
    if os.environ.get("POSTGRES_DSN"):
        try:
            from db_client import get_engine

            get_engine()  # eager-init pool so request-path latency is unaffected
            pg_engine_loaded = True
            logger.info("Postgres engine initialised (Phase 2)")
        except Exception as exc:  # noqa: BLE001 — Phase 2 is optional today.
            logger.warning("Postgres engine init skipped: %s", exc)
    else:
        logger.info("POSTGRES_DSN not set; Phase 2 (Postgres) inactive — Mongo path only.")

    from services.finding_triage import run_expiry_sweeper

    expiry_sweeper = asyncio.create_task(run_expiry_sweeper(db))

    yield

    # Shutdown: stop the expiry sweeper and update service, dispose Postgres pool, close Mongo.
    expiry_sweeper.cancel()
    if update_service:
        await update_service.stop()
    if pg_engine_loaded:
        try:
            from db_client import dispose_engine

            await dispose_engine()
        except Exception as exc:  # noqa: BLE001
            logger.warning("Postgres dispose failed: %s", exc)
    client.close()

# Create the main app without a prefix
app = FastAPI(
    title="FortKnoxx Security Intelligence Platform",
    description=(
        "Unified security scanning API: SAST, DAST, SCA, IaC, secrets, "
        "container, plus experimental engines (ML pattern detector, business "
        "logic, LLM adversarial, auth)."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

# OpenTelemetry tracing — no-op unless OTEL_EXPORTER_OTLP_ENDPOINT is set.
try:
    from utils.telemetry import init_telemetry
    init_telemetry(app=app)
except Exception as _otel_exc:
    logger.debug("OTel init skipped: %s", _otel_exc)

# Every /api route requires authentication unless it is explicitly mounted
# on ``public_router`` (liveness probe, session login, runner endpoints that
# carry their own per-runner tokens). Default deny: a new route added to
# api_router is protected without anyone having to remember to protect it.
from auth.api_auth import require_api_auth

api_router = APIRouter(prefix="/api", dependencies=[Depends(require_api_auth)])
public_router = APIRouter(prefix="/api")

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# OWASP Top 10 Mapping
# OWASP categories live in services.owasp (Phase 1.5).
from services.owasp import OWASP_CATEGORIES

# Define Models
# Schemas live in api.schemas now (Phase 1 decomposition). Re-exported
# here so the rest of server.py keeps working without changes.
from api.schemas import (
    AIFixRequest,
    ReportRequest,
    Repository,
    RepositoryCreate,
    Scan,
    Vulnerability,
)
from api import deps as api_deps
from services.result_safety import safe_findings
from services.scan_state import ScanState, derive_terminal_status, scanner_runs_from_details
from services.scan_profiles import UnknownProfileError, get_profile as get_scan_profile
from services.scan_categories import UnknownCategoryError, apply_categories, parse_categories, required_for

# NOTE: APIKeysUpdate removed - duplicate of UpdateAPIKeysRequest from settings.models

# Utility Functions
def get_secure_clone_dir(repo_id: str) -> Optional[str]:
    """
    Get a secure clone directory path with restricted permissions.
    Returns None if repo_id is invalid.
    """
    # Validate repo_id to prevent path traversal
    if not repo_id or '/' in repo_id or '\\' in repo_id or '..' in repo_id:
        return None

    # Use a more secure base directory with restricted permissions
    base_dir = os.environ.get('FORTKNOXX_CLONE_DIR', '/tmp/fortknoxx_repos')

    # Create base directory with restricted permissions if it doesn't exist
    if not os.path.exists(base_dir):
        os.makedirs(base_dir, mode=0o700, exist_ok=True)

    return os.path.join(base_dir, repo_id)


async def clone_repository(repo_url: str, token: str, branch: str, repo_id: str) -> Optional[str]:
    """Clone repository to local directory with automatic branch detection"""
    try:
        # Get secure clone directory
        clone_dir = get_secure_clone_dir(repo_id)
        if not clone_dir:
            logger.error(f"Invalid repo_id: {repo_id}")
            return None

        if os.path.exists(clone_dir):
            shutil.rmtree(clone_dir)

        os.makedirs(clone_dir, exist_ok=True)

        # Parse URL and inject token
        if "github.com" in repo_url:
            auth_url = repo_url.replace("https://", f"https://{token}@")
        elif "gitlab.com" in repo_url:
            auth_url = repo_url.replace("https://", f"https://oauth2:{token}@")
        else:
            auth_url = repo_url

        # Try to detect available branches
        branches_to_try = [branch, "main", "master", "develop", "dev"]
        # Remove duplicates while preserving order
        seen = set()
        branches_to_try = [b for b in branches_to_try if not (b in seen or seen.add(b))]

        last_error = None
        for branch_name in branches_to_try:
            cmd = ["git", "clone", "--depth", "1", "-b", branch_name, auth_url, clone_dir]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)

            if result.returncode == 0:
                if branch_name != branch:
                    logger.warning(f"Branch '{branch}' not found, used '{branch_name}' instead")
                logger.info(f"Successfully cloned repository to {clone_dir} (branch: {branch_name})")
                return clone_dir
            else:
                last_error = result.stderr
                # Clean up failed attempt before next try
                if os.path.exists(clone_dir):
                    shutil.rmtree(clone_dir)
                os.makedirs(clone_dir, exist_ok=True)

        # If all branches failed, log the last error
        logger.error(f"Failed to clone repository with any branch. Last error: {last_error}")
        return None
    except Exception as e:
        logger.error(f"Error cloning repository: {str(e)}")
        return None

@functools.lru_cache(maxsize=1)
def _resolve_semgrep() -> Optional[str]:
    """Resolve a Semgrep binary that actually RUNS.

    WHY: relying on ``shutil.which("semgrep")`` trusts PATH order, so a
    broken global install (e.g. a host Python whose ``opentelemetry``
    exporter is too new — the classic ``_create_exp_backoff_generator``
    ImportError) shadows the working one bundled in this backend's venv
    and silently kills every SAST scan.

    Resolution order, each verified with ``--version`` (rc 0):
      1. ``pysemgrep`` next to this interpreter — the real entrypoint in
         THIS env; unlike the ``semgrep`` shim it does not re-resolve via
         PATH, so it can't pick up a broken global ``pysemgrep``.
      2. ``semgrep`` next to this interpreter (the venv shim).
      3. ``pysemgrep`` / ``semgrep`` from PATH (last resort).
    Returns the working binary path, or None if none run.
    """
    venv_bin = os.path.dirname(sys.executable)
    # Semgrep lives in its OWN venv (Docker: /opt/semgrep; local:
    # backend/.tools/semgrep) because current releases pin OpenTelemetry/
    # mcp/PyJWT versions that conflict with the app, and the old in-app
    # 1.66 pin can no longer parse the live rule registry (rc 7, 0 results).
    tool_bin = Path(__file__).resolve().parent / ".tools" / "semgrep" / "bin"
    candidates = [
        os.environ.get("FORTKNOXX_SEMGREP_BIN"),
        str(tool_bin / "pysemgrep"),
        os.path.join(venv_bin, "pysemgrep"),
        os.path.join(venv_bin, "semgrep"),
        shutil.which("pysemgrep"),
        shutil.which("semgrep"),
    ]
    for path in candidates:
        if not path or not os.path.exists(path):
            continue
        try:
            probe = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=30)
            if probe.returncode == 0:
                logger.info("Semgrep resolved to %s", path)
                return path
            logger.warning("Semgrep at %s is not runnable (rc=%s), trying next", path, probe.returncode)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Semgrep at %s failed to run (%s), trying next", path, exc)
    return None


async def run_semgrep_scan(repo_path: str) -> List[Dict]:
    """Run Semgrep SAST scan with comprehensive rulesets"""
    # Raises instead of returning [] so the execution report can tell a
    # crashed scanner from a clean result (see services.scan_state).
    semgrep_bin = _resolve_semgrep()
    if not semgrep_bin:
        raise RuntimeError("Semgrep not available")

    # Shared with the benchmark harness so published metrics describe
    # exactly this rule set (registry packs + FortKnoxx custom pack).
    from engines.sast_config import run_semgrep

    results, _errors = await asyncio.to_thread(run_semgrep, semgrep_bin, repo_path)
    return results

async def run_gitleaks_scan(repo_path: str) -> List[Dict]:
    """Run Gitleaks secret detection"""
    if not shutil.which("gitleaks"):
        raise RuntimeError("Gitleaks not available")

    output_file = f"{repo_path}/gitleaks-report.json"
    cmd = [
        "gitleaks",
        "detect",
        "--source", repo_path,
        "--report-path", output_file,
        "--report-format", "json",
        "--no-git"
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    # Exit 1 means "leaks found"; anything else without a report is a crash.
    if not os.path.exists(output_file):
        if result.returncode not in (0, 1):
            raise RuntimeError(f"Gitleaks exited {result.returncode}: {result.stderr[:300]}")
        return []
    with open(output_file, 'r') as f:
        data = json.load(f)
    return data if isinstance(data, list) else []

async def run_trivy_scan(repo_path: str) -> List[Dict]:
    """Run Trivy dependency scan"""
    if not shutil.which("trivy"):
        raise RuntimeError("Trivy not available")

    cmd = [
        "trivy",
        "fs",
        "--format", "json",
        "--quiet",
        repo_path
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    if result.returncode != 0:
        raise RuntimeError(f"Trivy exited {result.returncode}: {result.stderr[:300]}")
    data = json.loads(result.stdout or "{}")
    vulnerabilities = []
    for result_item in data.get("Results", []) or []:
        vulnerabilities.extend(result_item.get("Vulnerabilities", []) or [])
    return vulnerabilities

async def run_checkov_scan(repo_path: str) -> List[Dict]:
    """Run Checkov IaC scan"""
    if not shutil.which("checkov"):
        raise RuntimeError("Checkov not available")

    cmd = [
        "checkov",
        "-d", repo_path,
        "-o", "json",
        "--quiet"
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    # Exit 1 = failed checks found; >1 = Checkov itself broke.
    if result.returncode not in (0, 1):
        raise RuntimeError(f"Checkov exited {result.returncode}: {result.stderr[:300]}")
    if not result.stdout.strip():
        return []
    data = json.loads(result.stdout)
    # One framework -> a dict; several (e.g. terraform + dockerfile) -> a list.
    reports = data if isinstance(data, list) else [data]
    failed: list = []
    for report in reports:
        if isinstance(report, dict):
            failed.extend((report.get("results") or {}).get("failed_checks", []) or [])
    return failed

# Severity / OWASP normalisation moved to services.normalisation (Phase 1.5).
from services.normalisation import map_to_owasp, normalize_severity  # noqa: E402,F401

# Score calculations live in services.scoring (Phase 1.5).
from services.scoring import (
    calculate_compliance_score,
    calculate_quality_score,
    calculate_security_score,
)

async def process_scan_with_timeout(
    repo_id: str,
    scan_id: str,
    repo_path: str,
    tier: str | None = None,
    required_scanners: tuple[str, ...] = (),
    timeout_override: int | None = None,
    categories: tuple[str, ...] = (),
):
    """
    Wrapper function that enforces total scan timeout.
    This prevents scans from running indefinitely.
    """
    scan_limits = get_scan_limits()
    total_timeout = timeout_override or scan_limits.total_scan_timeout  # Default: 3600 seconds (1 hour)

    try:
        await asyncio.wait_for(
            process_scan_results(
                repo_id, scan_id, repo_path, tier=tier,
                required_scanners=required_scanners, categories=categories,
            ),
            timeout=total_timeout
        )
    except asyncio.TimeoutError:
        logger.error(f"Scan {scan_id} exceeded total timeout of {total_timeout}s")
        # Update scan status to timeout
        await db.scans.update_one(
            {"id": scan_id},
            {"$set": {
                "status": ScanState.TIMED_OUT.value,
                "completed_at": datetime.now(timezone.utc).isoformat(),
                "error_message": f"Scan exceeded maximum allowed time ({total_timeout}s)"
            }}
        )
        await db.repositories.update_one(
            {"id": repo_id},
            {"$set": {"scan_status": ScanState.TIMED_OUT.value}}
        )
        # Cleanup
        if os.path.exists(repo_path):
            shutil.rmtree(repo_path)
    except Exception as e:
        logger.error(f"Unexpected error in scan wrapper: {str(e)}")
        # The inner process_scan_results should handle its own errors,
        # but this catches any unexpected issues
        raise


async def run_scanner_with_tracking(
    scanner_name: str,
    scanner_func,
    execution_report: ScanExecutionReport,
    enabled: bool = True,
    available: bool = True,
    timeout_seconds: int = 300
) -> list:
    """
    Run a scanner with tracking and error handling.
    Returns results list (empty if failed/skipped).
    """
    if not enabled:
        execution_report.record_scanner_result(
            scanner_name, success=True, skipped=True, skip_reason="Disabled in settings"
        )
        logger.info(f"{scanner_name}: Disabled in settings")
        return []

    if not available:
        execution_report.record_scanner_result(
            scanner_name, success=False, error_message="Scanner not available/installed"
        )
        logger.warning(f"{scanner_name}: Scanner not available")
        return []

    started = asyncio.get_event_loop().time()

    def _elapsed_ms() -> int:
        return int((asyncio.get_event_loop().time() - started) * 1000)

    try:
        results = await asyncio.wait_for(scanner_func(), timeout=timeout_seconds)
        results = results if results is not None else []

        # Validate results is a list
        if not isinstance(results, list):
            logger.warning(f"{scanner_name}: Expected list, got {type(results)}. Converting.")
            results = [results] if results else []

        execution_report.record_scanner_result(
            scanner_name, success=True, findings_count=len(results), duration_ms=_elapsed_ms()
        )
        logger.info(f"{scanner_name} completed: {len(results)} findings")
        return results

    except asyncio.TimeoutError:
        execution_report.record_scanner_result(
            scanner_name, success=False, error_message=f"Timed out after {timeout_seconds}s",
            duration_ms=_elapsed_ms(),
        )
        logger.error(f"{scanner_name}: Timed out after {timeout_seconds}s")
        return []

    except Exception as e:
        execution_report.record_scanner_result(
            scanner_name, success=False, error_message=str(e), duration_ms=_elapsed_ms()
        )
        logger.error(f"{scanner_name} failed: {str(e)}")
        return []


async def process_scan_results(
    repo_id: str,
    scan_id: str,
    repo_path: str,
    tier: str | None = None,
    required_scanners: tuple[str, ...] = (),
    categories: tuple[str, ...] = (),
):
    """Process all scan results and store vulnerabilities.

    ``tier`` ∈ {"fast", "deep", "auto", None}. When set, scanners outside
    the tier's allowlist are turned off for this scan only — user's saved
    enable/disable preferences are preserved otherwise.
    """

    # `normalize_severity` and `map_to_owasp` are imported at module
    # level from services.normalisation — no inline shadowing needed.

    # Initialize execution report for tracking scanner success/failure
    execution_report = ScanExecutionReport(scan_id=scan_id)
    scan_start_time = asyncio.get_event_loop().time()

    try:
        # Update scan status
        await db.scans.update_one(
            {"id": scan_id},
            {"$set": {"status": ScanState.RUNNING.value}}
        )

        # Initialize scan limits and progress tracking
        scan_limits = get_scan_limits()
        repo_analyzer = RepoAnalyzer(scan_limits)
        llm_batcher = LLMBatcher(scan_limits)

        # Analyze repository for optimal scan strategy
        logger.info("Analyzing repository size and structure...")
        repo_stats = repo_analyzer.analyze_repo(repo_path)
        logger.info(f"Repository analysis: {repo_stats.total_files} files, {repo_stats.total_size_mb:.1f}MB, "
                   f"{repo_stats.source_files} source files, languages: {repo_stats.languages_detected}")

        # Log warnings for large repos
        for warning in repo_stats.warnings:
            logger.warning(warning)

        # Store repo stats in scan metadata
        await db.scans.update_one(
            {"id": scan_id},
            {"$set": {
                "repo_stats": {
                    "total_files": repo_stats.total_files,
                    "total_size_mb": round(repo_stats.total_size_mb, 2),
                    "source_files": repo_stats.source_files,
                    "test_files": repo_stats.test_files,
                    "security_relevant_files": repo_stats.security_relevant_files,
                    "languages": repo_stats.languages_detected,
                    "is_large_repo": repo_stats.is_large_repo,
                    "estimated_scan_time_minutes": repo_stats.estimated_scan_time_minutes
                }
            }}
        )

        # Get priority files for AI analysis (limited for large repos)
        priority_files = []
        if repo_stats.is_large_repo:
            priority_files = repo_analyzer.get_priority_files(repo_path)
            logger.info(f"Large repo: AI analysis limited to {len(priority_files)} priority files")

        # Load scanner settings
        logger.info("Loading scanner settings...")
        scanner_settings = await settings_manager.get_scanner_settings()
        logger.info(f"Scanner settings loaded: {scanner_settings.model_dump()}")

        # Apply tier override (fast vs deep) if requested. Resolved tier is
        # stored on the scan record so the UI can display which mode ran.
        if tier:
            from engines.tiers import resolve_tier, apply_tier
            decision = resolve_tier(tier, repo_path)
            scanner_settings = apply_tier(scanner_settings, decision.tier)
            logger.info(
                "Tier resolved: %s (reason=%s, diff_lines=%d, forced=%s)",
                decision.tier, decision.reason, decision.diff_lines, decision.forced,
            )
            await db.scans.update_one(
                {"id": scan_id},
                {"$set": {
                    "tier": decision.tier,
                    "tier_reason": decision.reason,
                    "tier_diff_lines": decision.diff_lines,
                }},
            )

        if categories:
            # Category-scoped scan (MCP scan_secrets / scan_iac / ...): only
            # those scanners run; never enables one the user turned off.
            scanner_settings = apply_categories(scanner_settings, categories)
            await db.scans.update_one({"id": scan_id}, {"$set": {"categories": list(categories)}})

        # Core scanners run through run_scanner_with_tracking so a crash or a
        # missing binary is recorded and the scan ends PARTIAL, not "clean".
        semgrep_results = await run_scanner_with_tracking(
            "semgrep", lambda: run_semgrep_scan(repo_path), execution_report,
            enabled=scanner_settings.enable_semgrep, timeout_seconds=1800,
        )
        gitleaks_results = await run_scanner_with_tracking(
            "gitleaks", lambda: run_gitleaks_scan(repo_path), execution_report,
            enabled=scanner_settings.enable_gitleaks, timeout_seconds=600,
        )
        trivy_results = await run_scanner_with_tracking(
            "trivy", lambda: run_trivy_scan(repo_path), execution_report,
            enabled=scanner_settings.enable_trivy, timeout_seconds=900,
        )
        checkov_results = await run_scanner_with_tracking(
            "checkov", lambda: run_checkov_scan(repo_path), execution_report,
            enabled=scanner_settings.enable_checkov, timeout_seconds=900,
        )

        # Run new free security scanners
        bandit_scanner = BanditScanner()
        trufflehog_scanner = TruffleHogScanner()
        grype_scanner = GrypeScanner()
        eslint_scanner = ESLintSecurityScanner()

        bandit_results = []
        trufflehog_results = []
        grype_results = []
        eslint_results = []

        bandit_results = await run_scanner_with_tracking(
            "bandit", lambda: bandit_scanner.scan(repo_path), execution_report,
            enabled=scanner_settings.enable_bandit, available=await bandit_scanner.is_available(),
            timeout_seconds=900,
        )
        trufflehog_results = await run_scanner_with_tracking(
            "trufflehog", lambda: trufflehog_scanner.scan(repo_path, scan_history=True), execution_report,
            enabled=scanner_settings.enable_trufflehog, available=await trufflehog_scanner.is_available(),
            timeout_seconds=900,
        )
        grype_results = await run_scanner_with_tracking(
            "grype", lambda: grype_scanner.scan(repo_path), execution_report,
            enabled=scanner_settings.enable_grype, available=await grype_scanner.is_available(),
            timeout_seconds=900,
        )

        # SIE P2/P3 scanners: KICS (IaC), Kubescape (K8s manifests), agent skills / MCP configs.
        kics_scanner, kubescape_scanner, skill_scanner = KICSScanner(), KubescapeScanner(), AgentSkillScanner()
        kics_results = await run_scanner_with_tracking(
            "kics", lambda: kics_scanner.scan(repo_path), execution_report,
            enabled=scanner_settings.enable_kics, available=await kics_scanner.is_available(),
            timeout_seconds=900,
        )
        kubescape_results = await run_scanner_with_tracking(
            "kubescape", lambda: kubescape_scanner.scan(repo_path), execution_report,
            enabled=scanner_settings.enable_kubescape, available=await kubescape_scanner.is_available(),
            timeout_seconds=900,
        )
        agent_skill_results = await run_scanner_with_tracking(
            "agent_skill_scanner", lambda: skill_scanner.scan(repo_path), execution_report,
            enabled=scanner_settings.enable_agent_skill_scanner, timeout_seconds=600,
        )
        ci_workflow_results = await run_scanner_with_tracking(
            "ci_workflow_scanner", lambda: CIWorkflowScanner().scan(repo_path), execution_report,
            enabled=scanner_settings.enable_ci_workflow_scanner, timeout_seconds=600,
        )
        dependency_confusion_results = await run_scanner_with_tracking(
            "dependency_confusion_scanner",
            lambda: DependencyConfusionScanner().scan(
                repo_path,
                registry_lookup=scanner_settings.dependency_confusion_registry_lookup,
                mirrors=scanner_settings.dependency_confusion_mirrors,
            ),
            execution_report,
            enabled=scanner_settings.enable_dependency_confusion_scanner, timeout_seconds=600,
        )
        # Route inventory for live API tests and the catalogue (tasks 2.4, 2.5).
        try:
            from services.api_catalog import refresh_code_routes
            route_counts = await refresh_code_routes(db, repo_id, repo_path)
            logger.info("API route inventory refreshed: %s", route_counts)
        except Exception as exc:  # noqa: BLE001 — inventory is best-effort, never fails a scan
            logger.warning("API route inventory refresh failed: %s", exc)

        # Run ESLint if enabled and available (JavaScript/TypeScript security)
        if scanner_settings.enable_eslint and await eslint_scanner.is_available():
            eslint_results = await eslint_scanner.scan(repo_path)
            logger.info(f"ESLint scan completed: {len(eslint_results)} issues found")
        elif not scanner_settings.enable_eslint:
            logger.info("ESLint: Disabled in settings")

        # Brakeman — Ruby on Rails SAST. Skips gracefully when the binary
        # is absent or the repo has no Ruby sources.
        brakeman_results = []
        if scanner_settings.enable_brakeman:
            brakeman_results = await brakeman_scanner.scan(repo_path)
            logger.info(f"Brakeman scan completed: {len(brakeman_results)} Ruby/Rails issues found")
        else:
            logger.info("Brakeman: Disabled in settings")

        # njsscan — JavaScript/Node.js/React Native SAST (MobSF team).
        njsscan_results = []
        if scanner_settings.enable_njsscan:
            njsscan_results = await njsscan_scanner.scan(repo_path)
            logger.info(f"njsscan scan completed: {len(njsscan_results)} JS/Node issues found")
        else:
            logger.info("njsscan: Disabled in settings")

        # Initialize quality scanners
        pylint_scanner = PylintScanner()
        flake8_scanner = Flake8Scanner()
        radon_scanner = RadonScanner()
        shellcheck_scanner = ShellCheckScanner()
        hadolint_scanner = HadolintScanner()

        # Initialize compliance scanners
        pip_audit_scanner = PipAuditScanner()
        npm_audit_scanner = NpmAuditScanner()
        syft_scanner = SyftScanner()

        # Quality scan results
        pylint_results = []
        flake8_results = []
        radon_results = []
        shellcheck_results = []
        hadolint_results = []

        # Compliance scan results
        pip_audit_results = []
        npm_audit_results = []
        syft_results = []

        # Run quality scanners (if enabled)
        if scanner_settings.enable_pylint and await pylint_scanner.is_available():
            pylint_results = await pylint_scanner.scan(repo_path)
            logger.info(f"Pylint scan completed: {len(pylint_results)} issues found")
        elif not scanner_settings.enable_pylint:
            logger.info("Pylint: Disabled in settings")

        if scanner_settings.enable_flake8 and await flake8_scanner.is_available():
            flake8_results = await flake8_scanner.scan(repo_path)
            logger.info(f"Flake8 scan completed: {len(flake8_results)} issues found")
        elif not scanner_settings.enable_flake8:
            logger.info("Flake8: Disabled in settings")

        if scanner_settings.enable_radon and await radon_scanner.is_available():
            radon_results = await radon_scanner.scan(repo_path)
            logger.info(f"Radon scan completed: {len(radon_results)} complexity issues found")
        elif not scanner_settings.enable_radon:
            logger.info("Radon: Disabled in settings")

        if scanner_settings.enable_shellcheck and await shellcheck_scanner.is_available():
            shellcheck_results = await shellcheck_scanner.scan(repo_path)
            logger.info(f"ShellCheck scan completed: {len(shellcheck_results)} issues found")
        elif not scanner_settings.enable_shellcheck:
            logger.info("ShellCheck: Disabled in settings")

        if scanner_settings.enable_hadolint and await hadolint_scanner.is_available():
            hadolint_results = await hadolint_scanner.scan(repo_path)
            logger.info(f"Hadolint scan completed: {len(hadolint_results)} Dockerfile issues found")
        elif not scanner_settings.enable_hadolint:
            logger.info("Hadolint: Disabled in settings")

        # Run enhanced quality scanners
        sqlfluff_results = []
        if scanner_settings.enable_sqlfluff:
            sqlfluff_results = await sqlfluff_scanner.scan(repo_path)
            logger.info(f"SQLFluff scan completed: {len(sqlfluff_results)} SQL issues found")
        else:
            logger.info("SQLFluff: Disabled in settings")

        pydeps_results = []
        if scanner_settings.enable_pydeps:
            pydeps_results = await pydeps_scanner.scan(repo_path)
            logger.info(f"pydeps scan completed: {len(pydeps_results)} architecture issues found")
        else:
            logger.info("pydeps: Disabled in settings")

        # Run Nuclei for configuration and template-based scanning
        nuclei_results = []
        if scanner_settings.enable_nuclei:
            nuclei_results = await nuclei_scanner.scan(repo_path)
            logger.info(f"Nuclei scan completed: {len(nuclei_results)} configuration issues found")
        else:
            logger.info("Nuclei: Disabled in settings")

        # CodeQL — semantic/taint SAST. DEEP-tier only and gated behind
        # enable_codeql (default off): it builds a multi-minute database
        # and requires the CodeQL CLI. Skips gracefully when unavailable.
        codeql_results = []
        if scanner_settings.enable_codeql:
            codeql_scanner = CodeQLScanner()
            if await codeql_scanner.is_available():
                codeql_results = await run_with_timeout(
                    codeql_scanner.scan(repo_path),
                    timeout_seconds=scan_limits.ai_scanner_timeout,
                    name="CodeQL",
                    default_return=[],
                )
                logger.info(f"CodeQL scan completed: {len(codeql_results)} semantic issues found")
            else:
                logger.warning("CodeQL: enabled but CLI not installed — skipping")
        else:
            logger.info("CodeQL: Disabled in settings")

        # Run enhanced security scanners (High Value Additions)
        # Get Snyk token from settings
        api_keys = await settings_manager.get_api_keys()
        snyk_token = api_keys.get("snyk_token")

        snyk_results = []
        if scanner_settings.enable_snyk:
            snyk_results = await snyk_scanner.scan(repo_path, snyk_token=snyk_token)
            logger.info(f"Snyk scan completed: {len(snyk_results)} dependency/code issues found")
        else:
            logger.info("Snyk: Disabled in settings")

        gosec_results = []
        if scanner_settings.enable_gosec:
            gosec_results = await gosec_scanner.scan(repo_path)
            logger.info(f"Gosec scan completed: {len(gosec_results)} Go security issues found")
        else:
            logger.info("Gosec: Disabled in settings")

        # DISABLED: cargo-audit (Rust-specific, not installed)
        cargo_audit_results = []
        # cargo_audit_results = await cargo_audit_scanner.scan(repo_path)
        # logger.info(f"cargo-audit scan completed: {len(cargo_audit_results)} Rust issues found")

        spotbugs_results = []
        if scanner_settings.enable_spotbugs:
            spotbugs_results = await spotbugs_scanner.scan(repo_path)
            logger.info(f"SpotBugs scan completed: {len(spotbugs_results)} Java issues found")
        else:
            logger.info("SpotBugs: Disabled in settings")

        pyre_results = []
        if scanner_settings.enable_pyre:
            pyre_results = await pyre_scanner.scan(repo_path)
            logger.info(f"Pyre scan completed: {len(pyre_results)} Python type issues found")
        else:
            logger.info("Pyre: Disabled in settings")

        # ZAP Static Scanner (web security patterns)
        zap_results = []
        if scanner_settings.enable_zap:
            zap_results = await zap_scanner.scan(repo_path)
            logger.info(f"ZAP static scan completed: {len(zap_results)} web security issues found")
        else:
            logger.info("ZAP: Disabled in settings")

        # API Fuzzer Scanner (dedicated API security testing)
        api_fuzzer_results = []
        if scanner_settings.enable_api_fuzzer:
            api_fuzzer_results = await api_fuzzer_scanner.scan(repo_path)
            logger.info(f"API Fuzzer scan completed: {len(api_fuzzer_results)} API issues found")
        else:
            logger.info("API Fuzzer: Disabled in settings")

        horusec_results = []
        if scanner_settings.enable_horusec:
            horusec_results = await horusec_scanner.scan(repo_path)
            logger.info(f"Horusec scan completed: {len(horusec_results)} multi-language issues found")
        else:
            logger.info("Horusec: Disabled in settings")

        # ===== EXTENDED-COVERAGE RUNTIME SCANNERS (DEEP tier) =====
        # These need external context a repo scan doesn't have, so each is
        # gated on its required config and skips loudly (never blocks the
        # scan) when that context is missing. Secrets come from the API-key
        # store / ambient env, not scanner_settings.
        extended_api_keys = await settings_manager.get_api_keys()

        # Schemathesis — OpenAPI fuzzing against a RUNNING API (needs base_url).
        schemathesis_results = []
        if scanner_settings.enable_schemathesis:
            base_url = scanner_settings.schemathesis_base_url
            if base_url:
                schemathesis_results = await run_with_timeout(
                    SchemathesisScanner().scan(repo_path, base_url=base_url),
                    timeout_seconds=scan_limits.ai_scanner_timeout,
                    name="Schemathesis", default_return=[],
                )
                logger.info(f"Schemathesis scan completed: {len(schemathesis_results)} API issues found")
            else:
                logger.info("Schemathesis: enabled but no base_url configured — skipping")
        else:
            logger.info("Schemathesis: Disabled in settings")

        # garak — LLM red-team probes against a live model (needs an LLM key).
        garak_results = []
        if scanner_settings.enable_garak:
            llm_key = (extended_api_keys.get("openai_api_key")
                       or extended_api_keys.get("anthropic_api_key")
                       or extended_api_keys.get("gemini_api_key"))
            if llm_key:
                garak_env_key = "OPENAI_API_KEY" if extended_api_keys.get("openai_api_key") else None
                if garak_env_key and not os.environ.get(garak_env_key):
                    os.environ[garak_env_key] = extended_api_keys["openai_api_key"]
                garak_results = await run_with_timeout(
                    GarakScanner().scan(
                        model_type=scanner_settings.garak_model_type,
                        model_name=scanner_settings.garak_model_name,
                    ),
                    timeout_seconds=scan_limits.ai_scanner_timeout,
                    name="garak", default_return=[],
                )
                logger.info(f"garak scan completed: {len(garak_results)} LLM issues found")
            else:
                logger.info("garak: enabled but no LLM API key configured — skipping")
        else:
            logger.info("garak: Disabled in settings")

        # promptfoo — LLM prompt regression eval (uses repo promptfoo config).
        promptfoo_results = []
        if scanner_settings.enable_promptfoo:
            promptfoo_results = await run_with_timeout(
                PromptfooScanner().scan(repo_path),
                timeout_seconds=scan_limits.ai_scanner_timeout,
                name="promptfoo", default_return=[],
            )
            logger.info(f"promptfoo scan completed: {len(promptfoo_results)} prompt issues found")
        else:
            logger.info("promptfoo: Disabled in settings")

        # Prowler — cloud posture audit (uses ambient cloud creds).
        prowler_results = []
        if scanner_settings.enable_prowler:
            prowler_results = await run_with_timeout(
                ProwlerScanner().scan(provider=scanner_settings.prowler_provider),
                timeout_seconds=scan_limits.ai_scanner_timeout,
                name="Prowler", default_return=[],
            )
            logger.info(f"Prowler scan completed: {len(prowler_results)} cloud issues found")
        else:
            logger.info("Prowler: Disabled in settings")

        # kube-bench — K8s CIS benchmark (uses ambient kubeconfig).
        kube_bench_results = []
        if scanner_settings.enable_kube_bench:
            kube_bench_results = await run_with_timeout(
                KubeBenchScanner().scan(targets=scanner_settings.kube_bench_targets),
                timeout_seconds=scan_limits.ai_scanner_timeout,
                name="kube-bench", default_return=[],
            )
            logger.info(f"kube-bench scan completed: {len(kube_bench_results)} K8s CIS issues found")
        else:
            logger.info("kube-bench: Disabled in settings")

        # kube-hunter — K8s runtime probe (local cluster or remote target).
        kube_hunter_results = []
        if scanner_settings.enable_kube_hunter:
            kube_hunter_results = await run_with_timeout(
                KubeHunterScanner().scan(remote=scanner_settings.kube_hunter_remote),
                timeout_seconds=scan_limits.ai_scanner_timeout,
                name="kube-hunter", default_return=[],
            )
            logger.info(f"kube-hunter scan completed: {len(kube_hunter_results)} K8s runtime issues found")
        else:
            logger.info("kube-hunter: Disabled in settings")

        # Run compliance scanners (if enabled)
        if scanner_settings.enable_pip_audit and await pip_audit_scanner.is_available():
            pip_audit_results = await pip_audit_scanner.scan(repo_path)
            logger.info(f"pip-audit scan completed: {len(pip_audit_results)} vulnerabilities found")
        elif not scanner_settings.enable_pip_audit:
            logger.info("pip-audit: Disabled in settings")

        if scanner_settings.enable_npm_audit and await npm_audit_scanner.is_available():
            npm_audit_results = await npm_audit_scanner.scan(repo_path)
            logger.info(f"npm-audit scan completed: {len(npm_audit_results)} vulnerabilities found")
        elif not scanner_settings.enable_npm_audit:
            logger.info("npm-audit: Disabled in settings")

        if scanner_settings.enable_syft and await syft_scanner.is_available():
            syft_results = await syft_scanner.scan(repo_path)
            logger.info(f"Syft scan completed: {len(syft_results)} license issues found")
        elif not scanner_settings.enable_syft:
            logger.info("Syft: Disabled in settings")

        # ===== AI-POWERED SECURITY ENGINES =====
        logger.info("Starting AI-powered security analysis...")
        if repo_stats.is_large_repo:
            logger.info(f"Large repo mode: AI scanners will use {scan_limits.ai_scanner_timeout}s timeout")

        # 1. Zero-Day Detection (ML Anomaly Detector)
        zero_day_results = []
        if scanner_settings.enable_zero_day_detector:
            if ML_DETECTOR_AVAILABLE and MLAnomalyDetector is not None:
                try:
                    ml_detector = MLAnomalyDetector()
                    # Use timeout for AI scanner
                    zero_day_anomalies = await run_with_timeout(
                        ml_detector.analyze_repository(repo_path),
                        timeout_seconds=scan_limits.ai_scanner_timeout,
                        name="ML Pattern Detector (experimental)",
                        default_return=[]
                    )
                    zero_day_results = zero_day_anomalies or []
                    logger.info(f"Zero-Day Detector completed: {len(zero_day_results)} anomalies found")
                except Exception as e:
                    logger.error(f"Zero-Day Detector failed: {str(e)}")
            else:
                logger.warning("Zero-Day Detector: ML components not available (PyTorch/NumPy issue). Scanner skipped.")
        else:
            logger.info("Zero-Day Detector: Disabled in settings")

        # 2. Business Logic Scanner
        business_logic_results = []
        if scanner_settings.enable_business_logic_scanner:
            if FLOW_ANALYZER_AVAILABLE and FlowAnalyzer is not None:
                try:
                    flow_analyzer = FlowAnalyzer()
                    # Use timeout for flow analysis
                    flow_graph = await run_with_timeout(
                        flow_analyzer.analyze_repository(repo_path),
                        timeout_seconds=scan_limits.ai_scanner_timeout,
                        name="Flow Analyzer",
                        default_return=None
                    )

                    if flow_graph:
                        logic_engine = LogicRuleEngine()
                        logic_violations = await run_with_timeout(
                            logic_engine.analyze_flow_graph(flow_graph, repo_path),
                            timeout_seconds=scan_limits.ai_scanner_timeout,
                            name="Logic Rule Engine",
                            default_return=[]
                        )
                        business_logic_results = logic_violations or []
                    logger.info(f"Business Logic Scanner completed: {len(business_logic_results)} violations found")
                except Exception as e:
                    logger.error(f"Business Logic Scanner failed: {str(e)}")
            else:
                logger.warning("Business Logic Scanner: ML components not available (NumPy issue). Scanner skipped.")
        else:
            logger.info("Business Logic Scanner: Disabled in settings")

        # 3. LLM Security Scanner
        llm_security_results = []
        if scanner_settings.enable_llm_security_scanner:
            try:
                # Get LLM API keys from settings for testing
                llm_api_keys = await settings_manager.get_api_keys()

                # Only run LLM security scanner if API keys are configured
                if llm_api_keys.get("openai_api_key") or llm_api_keys.get("anthropic_api_key") or llm_api_keys.get("gemini_api_key"):
                    llm_discovery = LLMSurfaceDiscovery()
                    llm_endpoints = await run_with_timeout(
                        llm_discovery.discover_llm_usage(repo_path),
                        timeout_seconds=scan_limits.ai_scanner_timeout,
                        name="LLM Discovery",
                        default_return=[]
                    )

                    if llm_endpoints:
                        payload_gen = AdversarialPayloadGenerator()
                        payloads = await payload_gen.generate_all_payloads()

                        # Convert API keys to format expected by tester
                        api_keys_dict = {}
                        if llm_api_keys.get("openai_api_key"):
                            api_keys_dict["openai"] = llm_api_keys["openai_api_key"]
                        if llm_api_keys.get("anthropic_api_key"):
                            api_keys_dict["anthropic"] = llm_api_keys["anthropic_api_key"]
                        if llm_api_keys.get("gemini_api_key"):
                            api_keys_dict["gemini"] = llm_api_keys["gemini_api_key"]

                        tester = AdversarialTester(api_keys=api_keys_dict)
                        # Limit sample size for large repos
                        sample_size = 5 if repo_stats.is_large_repo else 10
                        llm_vulns = await run_with_timeout(
                            tester.test_endpoints(llm_endpoints, payloads, sample_size=sample_size),
                            timeout_seconds=scan_limits.ai_scanner_timeout,
                            name="LLM Adversarial Testing",
                            default_return=[]
                        )
                        llm_security_results = llm_vulns or []
                        logger.info(f"LLM Security Scanner completed: {len(llm_security_results)} vulnerabilities found")
                    else:
                        logger.info("LLM Security Scanner: No LLM endpoints detected")
                else:
                    logger.info("LLM Security Scanner: Skipped (no API keys configured)")
            except Exception as e:
                logger.error(f"LLM Security Scanner failed: {str(e)}")
        else:
            logger.info("LLM Security Scanner: Disabled in settings")

        # 4. Authentication & Authorization Scanner
        auth_scanner_results = []
        if scanner_settings.enable_auth_scanner:
            try:
                auth_analyzer = AuthStaticAnalyzer()
                auth_vulns = await run_with_timeout(
                    auth_analyzer.analyze_repository(repo_path),
                    timeout_seconds=scan_limits.ai_scanner_timeout,
                    name="Auth Scanner",
                    default_return=[]
                )
                auth_scanner_results = auth_vulns or []
                logger.info(f"Auth Scanner completed: {len(auth_scanner_results)} vulnerabilities found")
            except Exception as e:
                logger.error(f"Auth Scanner failed: {str(e)}")
        else:
            logger.info("Auth Scanner: Disabled in settings")

        # Aggregate scanner results.
        # ScanAggregator owns the per-finding state (vulnerabilities,
        # quality_issues, compliance_issues, severity_counts) and has
        # one method per scanner. The class lives in
        # services/scan_aggregator.py and is unit-tested independently.
        from services.scan_aggregator import ScanAggregator

        aggregator = ScanAggregator(repo_id=repo_id, scan_id=scan_id)
        await db.scans.update_one({"id": scan_id}, {"$set": {"status": ScanState.NORMALIZING.value}})

        # Structured-output scanners.
        aggregator.add_semgrep(semgrep_results)
        aggregator.add_gitleaks(gitleaks_results)
        aggregator.add_trivy(trivy_results)
        aggregator.add_checkov(checkov_results)

        # Dict-shaped scanner outputs (already vuln-like).
        aggregator.add_bandit(bandit_results)
        # Interprocedural Java taint detector: finds flows that cross method /
        # file boundaries, which Semgrep OSS taint (intraprocedural) cannot.
        # Same rollback switch as the verifier.
        dataflow_results: list = []
        if os.environ.get("FORTKNOXX_DATAFLOW_VERIFY", "1") != "0" and (not categories or "sast" in categories):
            try:
                from engines.triage.dataflow.detector import scan_java
                dataflow_results = await asyncio.to_thread(scan_java, repo_path)
            except Exception as exc:  # noqa: BLE001 - never fail the scan on this pass
                logger.exception("Dataflow detector failed: %s", exc)
        aggregator.add_dataflow(dataflow_results)
        aggregator.add_trufflehog(trufflehog_results)
        aggregator.add_grype(grype_results)
        aggregator.add_eslint(eslint_results)
        aggregator.add_brakeman(brakeman_results)
        aggregator.add_njsscan(njsscan_results)
        aggregator.add_codeql(codeql_results)
        aggregator.add_quality(
            pylint_results + flake8_results + radon_results + shellcheck_results +
            hadolint_results + sqlfluff_results + pydeps_results
        )
        aggregator.add_nuclei(nuclei_results)
        aggregator.add_enhanced_security(
            snyk_results + gosec_results + cargo_audit_results +
            spotbugs_results + pyre_results + zap_results + api_fuzzer_results + horusec_results +
            # Extended-coverage runtime scanners (skip to [] without context).
            schemathesis_results + garak_results + promptfoo_results +
            prowler_results + kube_bench_results + kube_hunter_results +
            kics_results + kubescape_results + agent_skill_results + ci_workflow_results +
            dependency_confusion_results
        )
        aggregator.add_dep_audit(pip_audit_results + npm_audit_results)
        aggregator.add_compliance(syft_results)

        # AI-typed scanners (objects, not dicts).
        aggregator.add_zero_day(zero_day_results)
        aggregator.add_business_logic(business_logic_results)
        aggregator.add_llm_security(llm_security_results)
        aggregator.add_auth_scanner(auth_scanner_results)

        # Hand off to local names so the rest of process_scan_results
        # (false-positive filter, context analyzer, score calc, Mongo
        # writes) keeps working without changes.
        vulnerabilities = aggregator.vulnerabilities
        quality_issues = aggregator.quality_issues
        compliance_issues = aggregator.compliance_issues
        severity_counts = aggregator.severity_counts

        # Apply false positive filtering
        original_vuln_count = len(vulnerabilities)
        if vulnerabilities:
            logger.info(f"Applying false positive filters to {original_vuln_count} vulnerabilities...")
            vulnerabilities = filter_false_positives(
                vulnerabilities,
                confidence_threshold="medium",  # Show medium+ confidence issues
                enable_deduplication=True,
                enable_context_filtering=True
            )
            filter_stats = get_filter_stats(original_vuln_count, len(vulnerabilities))
            logger.info(f"False positive filtering: {original_vuln_count} → {len(vulnerabilities)} issues "
                       f"({filter_stats['reduction_percent']}% reduction)")

        # Validation gate — deterministic 7-question triage. Annotates each
        # finding with a `validation_gate` block and nudges confidence so
        # high-signal, reachable, first-party findings rank above noise.
        # Never removes findings and never hides critical/high; runs ahead of
        # the optional LLM triage. Default-on; set FORTKNOXX_VALIDATION_GATE=0
        # to disable for a fast rollback.
        if vulnerabilities and os.environ.get("FORTKNOXX_VALIDATION_GATE", "1") == "1":
            from engines.triage.validation_gate import apply_validation_gate
            vulnerabilities = apply_validation_gate(vulnerabilities)

        # Dataflow verification (deterministic, default-on). Re-checks SAST
        # injection/XSS/path findings with intraprocedural dataflow and moves
        # provably-safe ones to ``suppressed_findings`` (kept for audit, never
        # deleted). Runs before the paid LLM triage so refuted findings cost
        # nothing. Rollback: FORTKNOXX_DATAFLOW_VERIFY=0.
        dataflow_suppressed: list = []
        dataflow_counts: dict = {}
        if vulnerabilities:
            from engines.triage import dataflow_gate
            if dataflow_gate.enabled():
                vulnerabilities, dataflow_suppressed, dataflow_counts = await asyncio.to_thread(
                    dataflow_gate.apply_dataflow_verification, vulnerabilities, repo_path
                )
                for sup in dataflow_suppressed:
                    sev = sup.get("severity", "medium")
                    if severity_counts.get(sev, 0) > 0:
                        severity_counts[sev] -= 1

        # Triage pipeline (cross-scanner dedup + LLM verdict cache + ignore.yml).
        # Opt-in via FORTKNOXX_TRIAGE=1 while we ramp up; defaults to off so
        # existing scan output stays byte-identical until we flip the switch.
        if vulnerabilities and os.environ.get("FORTKNOXX_TRIAGE") == "1":
            try:
                from engines.triage import run_triage
                pre = len(vulnerabilities)
                vulnerabilities, triage_meta = await run_triage(
                    vulnerabilities,
                    repo_path=repo_path,
                    db=db,
                    orchestrator=globals().get("llm_orchestrator"),
                    enable_llm=os.environ.get("FORTKNOXX_TRIAGE_LLM", "1") == "1",
                )
                logger.info(
                    "Triage: %d → %d findings (cache_hits=%d, llm_calls=%d, suppressed=%d)",
                    pre,
                    len(vulnerabilities),
                    triage_meta["llm_cache_hits"],
                    triage_meta["llm_calls"],
                    triage_meta["suppressed_count"],
                )
            except Exception as exc:
                logger.exception("Triage pipeline failed, falling back to legacy filter only: %s", exc)

        # Perform context-aware analysis and enrichment
        enriched_vulns = None  # Track whether enrichment succeeded
        context_analysis_succeeded = False

        if vulnerabilities and os.path.exists(repo_path):
            logger.info("Starting context-aware analysis...")
            context_analyzer = ContextAnalyzer()

            try:
                # Analyze repository structure with timeout
                repo_structure = await asyncio.wait_for(
                    context_analyzer.analyze_repository_structure(repo_path),
                    timeout=60  # 1 minute timeout for structure analysis
                )
                logger.info(f"Repository structure analyzed: {repo_structure.get('total_files', 0)} files")

                # Enrich and prioritize vulnerabilities with timeout
                enriched_vulns = await asyncio.wait_for(
                    context_analyzer.prioritize_vulnerabilities(vulnerabilities, repo_path),
                    timeout=120  # 2 minute timeout for prioritization
                )

                # Replace vulnerabilities with enriched versions only if we got valid results
                if enriched_vulns is not None and len(enriched_vulns) > 0:
                    vulnerabilities = enriched_vulns
                    context_analysis_succeeded = True
                    logger.info(f"Context enrichment applied to {len(vulnerabilities)} vulnerabilities")
                else:
                    logger.warning("Context analyzer returned empty results, using original vulnerabilities")

            except asyncio.TimeoutError:
                logger.warning("Context analysis timed out, using original vulnerabilities without enrichment")
                execution_report.record_scanner_result(
                    "context_analyzer", success=False, error_message="Timed out"
                )
            except Exception as e:
                logger.error(f"Context analysis failed: {str(e)}, using original vulnerabilities")
                execution_report.record_scanner_result(
                    "context_analyzer", success=False, error_message=str(e)
                )
                # Continue with original vulnerabilities

        # The false-positive filter and context-analyzer enrichment can
        # reshape the vulnerabilities list. Push it back into the
        # aggregator and let it re-derive severity_counts in one place.
        # Evidence gate: heuristic / location-less findings go to a separate
        # "needs review" tier (stored, served by /vulnerabilities/{id}/review)
        # so they no longer inflate the main list, counts and score.
        review_findings: list = []
        if vulnerabilities:
            from engines.triage import evidence_gate
            from engines.triage.severity_floors import apply_severity_floors

            # CWE floors: an LLM-assigned severity can be raised, never lowered.
            apply_severity_floors(vulnerabilities)
            if evidence_gate.enabled():
                vulnerabilities, review_findings = evidence_gate.apply_evidence_gate(vulnerabilities)
        aggregator.vulnerabilities = vulnerabilities
        aggregator.recompute_severity_counts()
        severity_counts = aggregator.severity_counts

        # Generate priority report only if context analysis succeeded
        if context_analysis_succeeded and enriched_vulns:
            try:
                priority_report = context_analyzer.generate_priority_report(enriched_vulns)
                logger.info(f"Priority analysis complete: {priority_report.get('critical_priority', 0)} critical, "
                           f"{priority_report.get('high_priority', 0)} high priority issues")
            except Exception as e:
                logger.warning(f"Failed to generate priority report: {e}")

        # Store vulnerabilities (confirmed + needs-review, the latter tagged)
        to_store = vulnerabilities + review_findings
        if to_store:
            for vuln in to_store:
                if isinstance(vuln.get('created_at'), datetime):
                    vuln['created_at'] = vuln['created_at'].isoformat()
            await db.vulnerabilities.insert_many(to_store)

        # Store quality issues in separate collection
        if quality_issues:
            for issue in quality_issues:
                if isinstance(issue.get('created_at'), datetime):
                    issue['created_at'] = issue['created_at'].isoformat()
            await db.quality_issues.insert_many(quality_issues)

        # Store compliance issues in separate collection
        if compliance_issues:
            for issue in compliance_issues:
                if isinstance(issue.get('created_at'), datetime):
                    issue['created_at'] = issue['created_at'].isoformat()
            await db.compliance_issues.insert_many(compliance_issues)

        # Calculate security score
        security_score = calculate_security_score(
            severity_counts.get("critical", 0),
            severity_counts.get("high", 0),
            severity_counts.get("medium", 0),
            severity_counts.get("low", 0)
        )

        # Calculate quality score
        quality_score = calculate_quality_score(quality_issues)

        # Calculate compliance score
        compliance_score = calculate_compliance_score(compliance_issues)

        # Count files
        total_files = sum(1 for _ in Path(repo_path).rglob("*") if _.is_file())

        # Terminal verdict from real per-scanner outcomes (SIE §7.7): a scan
        # with a crashed or missing required scanner is PARTIAL, never clean.
        terminal_state, status_reasons = derive_terminal_status(
            execution_report.scanner_details, required_scanners=required_scanners
        )
        scan_status = terminal_state.value
        log = logger.warning if terminal_state != ScanState.COMPLETED else logger.info
        log("%s (scan %s -> %s)", execution_report.get_summary_message(), scan_id, scan_status)

        # Update scan with execution report
        await db.scans.update_one(
            {"id": scan_id},
            {"$set": {
                "status": scan_status,
                "status_reasons": status_reasons,
                "scanner_runs": scanner_runs_from_details(execution_report.scanner_details),
                "completed_at": datetime.now(timezone.utc).isoformat(),
                "total_files": total_files,
                "vulnerabilities_count": len(vulnerabilities),
                "suppressed_findings": dataflow_suppressed[:1000],
                "suppressed_count": len(dataflow_suppressed),
                "review_count": len(review_findings),
                "dataflow_verification": dataflow_counts,
                "quality_issues_count": len(quality_issues),
                "compliance_issues_count": len(compliance_issues),
                "critical_count": severity_counts.get("critical", 0),
                "high_count": severity_counts.get("high", 0),
                "medium_count": severity_counts.get("medium", 0),
                "low_count": severity_counts.get("low", 0),
                "security_score": security_score,
                "quality_score": quality_score,
                "compliance_score": compliance_score,
                "scan_results": {
                    "semgrep": len(semgrep_results),
                    "fortknoxx_dataflow": len(dataflow_results),
                    "gitleaks": len(gitleaks_results),
                    "trivy": len(trivy_results),
                    "checkov": len(checkov_results),
                    "bandit": len(bandit_results),
                    "trufflehog": len(trufflehog_results),
                    "grype": len(grype_results),
                    "eslint": len(eslint_results),
                    "pylint": len(pylint_results),
                    "flake8": len(flake8_results),
                    "radon": len(radon_results),
                    "shellcheck": len(shellcheck_results),
                    "hadolint": len(hadolint_results),
                    "sqlfluff": len(sqlfluff_results),
                    "pydeps": len(pydeps_results),
                    "nuclei": len(nuclei_results),
                    "snyk": len(snyk_results),
                    "gosec": len(gosec_results),
                    "cargo_audit": len(cargo_audit_results),
                    "spotbugs": len(spotbugs_results),
                    "pyre": len(pyre_results),
                    "zap": len(zap_results),
                    "api_fuzzer": len(api_fuzzer_results),
                    "horusec": len(horusec_results),
                    "pip_audit": len(pip_audit_results),
                    "npm_audit": len(npm_audit_results),
                    "syft": len(syft_results),
                    "kics": len(kics_results),
                    "kubescape": len(kubescape_results),
                    "agent_skill_scanner": len(agent_skill_results),
                    "ci_workflow_scanner": len(ci_workflow_results),
                    "dependency_confusion_scanner": len(dependency_confusion_results),
                    # AI-Powered Scanners
                    "zero_day": len(zero_day_results),
                    "business_logic": len(business_logic_results),
                    "llm_security": len(llm_security_results),
                    "auth_scanner": len(auth_scanner_results)
                },
                # Add execution report for visibility into scanner success/failures
                "execution_report": execution_report.to_dict()
            }}
        )

        # Update repository
        await db.repositories.update_one(
            {"id": repo_id},
            {"$set": {
                "last_scan": datetime.now(timezone.utc).isoformat(),
                "scan_status": scan_status
            }}
        )

        # Cleanup
        if os.path.exists(repo_path):
            shutil.rmtree(repo_path)

        logger.info(f"Scan {scan_id} completed with {len(vulnerabilities)} vulnerabilities")

    except asyncio.TimeoutError:
        logger.error(f"Scan {scan_id} timed out after exceeding total scan timeout")
        await db.scans.update_one(
            {"id": scan_id},
            {"$set": {
                "status": ScanState.TIMED_OUT.value,
                "completed_at": datetime.now(timezone.utc).isoformat(),
                "error_message": "Scan exceeded maximum allowed time",
                "execution_report": execution_report.to_dict() if execution_report else None
            }}
        )
        await db.repositories.update_one(
            {"id": repo_id},
            {"$set": {"scan_status": ScanState.TIMED_OUT.value}}
        )
        # Cleanup on timeout
        if os.path.exists(repo_path):
            shutil.rmtree(repo_path)

    except Exception as e:
        logger.exception(f"Error processing scan: {str(e)}")
        await db.scans.update_one(
            {"id": scan_id},
            {"$set": {
                "status": "failed",
                "completed_at": datetime.now(timezone.utc).isoformat(),
                "error_message": str(e),
                "execution_report": execution_report.to_dict() if execution_report else None
            }}
        )
        await db.repositories.update_one(
            {"id": repo_id},
            {"$set": {"scan_status": "failed"}}
        )
        # Cleanup on failure
        if os.path.exists(repo_path):
            shutil.rmtree(repo_path)

# Health and root routes now live in api.routes.health (Phase 1.5).
from api.routes import health as _health_routes
public_router.include_router(_health_routes.router)

from api.routes import auth_session as _auth_session_routes
public_router.include_router(_auth_session_routes.public_router)
api_router.include_router(_auth_session_routes.router)

# Repository read + delete routes now live in api.routes.repositories
# (Phase 1.5). The previously duplicated DELETE handler at line ~2737
# (`remove_repository`) is consolidated into the extracted version.
from api.routes import repositories as _repository_routes
api_router.include_router(_repository_routes.router)

@api_router.post("/scans/{repo_id}")
async def start_scan(
    repo_id: str,
    background_tasks: BackgroundTasks,
    tier: str = "auto",
    profile: str | None = None,
    categories: str | None = None,
):
    """Start a security scan for a repository.

    ``tier`` query param:
      • ``fast``  — secrets + linters + Semgrep/Bandit/ESLint (~seconds).
      • ``deep``  — full sweep including ML, DAST, runtime probes (minutes).
      • ``auto``  — pick fast for small diffs, deep for large/release branches.

    ``profile`` (quick | standard | comprehensive, see GET /api/policies)
    overrides ``tier`` and adds required scanners, a time limit, and the
    release-gate policy for this scan.
    """
    required_scanners: tuple[str, ...] = ()
    timeout_override: int | None = None
    try:
        scan_categories = parse_categories(categories)
    except UnknownCategoryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if profile:
        try:
            scan_profile = get_scan_profile(profile)
        except UnknownProfileError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        tier = scan_profile.tier
        required_scanners = scan_profile.required_scanners
        timeout_override = scan_profile.max_duration_minutes * 60
    # The scanners a category needs also define "complete" for this scan.
    required_scanners = tuple(sorted(set(required_scanners) | set(required_for(scan_categories))))
    try:
        # Get repository
        repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0})
        if not repo:
            raise HTTPException(status_code=404, detail="Repository not found")
        
        # Create scan record
        scan = Scan(repo_id=repo_id, profile=profile)
        scan_doc = scan.model_dump()
        scan_doc['started_at'] = scan_doc['started_at'].isoformat()
        await db.scans.insert_one(scan_doc)
        
        # Update repository status
        await db.repositories.update_one(
            {"id": repo_id},
            {"$set": {"scan_status": "scanning"}}
        )
        
        # Clone repository
        repo_path = await clone_repository(
            repo['url'],
            repo['access_token'],
            repo['branch'],
            repo_id
        )
        
        if not repo_path:
            raise HTTPException(status_code=500, detail="Failed to clone repository")
        
        # Start background scan with timeout enforcement
        background_tasks.add_task(
            process_scan_with_timeout, repo_id, scan.id, repo_path, tier,
            required_scanners, timeout_override, scan_categories,
        )

        return {
            "scan_id": scan.id,
            "status": ScanState.QUEUED.value,
            "tier": tier,
            "profile": profile,
            "categories": list(scan_categories),
            "status_url": f"/api/scans/detail/{scan.id}",
            "message": "Scan initiated successfully",
        }

    except HTTPException:
        raise  # keep 404s as 404s instead of folding them into a 500
    except Exception as e:
        logger.error(f"Error starting scan: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

# Scan read/delete routes moved to api.routes.scans (Phase 1.5).
# POST /scans/{repo_id} (start_scan) above keeps living here until the
# scan orchestrator service is extracted in Phase 1.6.
from api.routes import scans as _scan_routes
api_router.include_router(_scan_routes.router)
from api.routes import policies as _policy_routes  # noqa: E402
api_router.include_router(_policy_routes.router)
from api.routes import approvals as _approval_routes  # noqa: E402
api_router.include_router(_approval_routes.router)
from api.routes import identities as _identity_routes  # noqa: E402
api_router.include_router(_identity_routes.router)
from api.routes import catalog as _catalog_routes  # noqa: E402
api_router.include_router(_catalog_routes.router)
from api.routes import ingest as _ingest_routes  # noqa: E402
api_router.include_router(_ingest_routes.router)
from api.routes import retest as _retest_routes  # noqa: E402
api_router.include_router(_retest_routes.router)
from api.routes import triage as _triage_routes  # noqa: E402
api_router.include_router(_triage_routes.router)
from api.routes import risk as _risk_routes  # noqa: E402
api_router.include_router(_risk_routes.router)
from api.routes import runner_jobs as _runner_job_routes  # noqa: E402
api_router.include_router(_runner_job_routes.router)
from api.routes import assets as _asset_routes  # noqa: E402
api_router.include_router(_asset_routes.router)

# Findings list/summary/sbom routes moved to api.routes.findings (Phase 1.5).
from api.routes import findings as _findings_routes
api_router.include_router(_findings_routes.router)

@api_router.post("/ai/fix-recommendation")
async def get_ai_fix_recommendation(request: AIFixRequest):
    """Generate AI-powered fix recommendation for a vulnerability"""
    try:
        # Get vulnerability
        vuln = await db.vulnerabilities.find_one({"id": request.vulnerability_id}, {"_id": 0})
        if not vuln:
            raise HTTPException(status_code=404, detail="Vulnerability not found")
        
        # Prepare AI prompt
        prompt = f"""You are a security expert. Analyze this vulnerability and provide a detailed fix recommendation.

Vulnerability Details:
- Title: {vuln['title']}
- Severity: {vuln['severity']}
- OWASP Category: {vuln['owasp_category']} ({OWASP_CATEGORIES.get(vuln['owasp_category'], 'Unknown')})
- Description: {vuln['description']}
- File: {vuln['file_path']}
- Lines: {vuln['line_start']}-{vuln['line_end']}
- Code Snippet: {vuln['code_snippet']}

Provide:
1. Explanation of the vulnerability
2. Potential exploit scenarios
3. Step-by-step fix instructions
4. Secure code example
5. Prevention tips

Format your response in markdown."""

        orchestrator = LLMOrchestrator(db=db, settings_manager=settings_manager)
        # The orchestrator resolves model IDs against llm.model_registry —
        # a None / unknown / legacy value is auto-migrated to the current
        # default for the requested provider.
        model = request.model or orchestrator.get_default_model(request.provider)

        # Get AI response using vulnerability-specific method
        response = await orchestrator.generate_vulnerability_fix(
            provider=request.provider,
            model=model,
            vulnerability=vuln
        )
        
        # PoC linter (task 1.6): stored with warnings, never executed.
        from urllib.parse import urlparse as _urlparse

        from services.result_safety import lint_llm_code
        target_host = _urlparse(str(vuln.get("url") or "")).hostname
        safety_warnings = lint_llm_code(response or "", markdown=True, allowed_hosts={target_host} - {None})

        # Update vulnerability with fix recommendation
        await db.vulnerabilities.update_one(
            {"id": request.vulnerability_id},
            {"$set": {"fix_recommendation": response, "fix_recommendation_safety": safety_warnings}}
        )

        return {
            "vulnerability_id": request.vulnerability_id,
            "provider": request.provider,
            "model": request.model,
            "recommendation": response,
            "safety_warnings": safety_warnings,
        }
    
    except Exception as e:
        logger.error(f"Error generating AI fix: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

@api_router.get("/owasp/categories")
async def get_owasp_categories():
    """Get OWASP Top 10 categories"""
    return OWASP_CATEGORIES

# Stats route now lives in api.routes.stats (Phase 1.5).
from api.routes import stats as _stats_routes
api_router.include_router(_stats_routes.router)

# Settings routes moved to api.routes.settings (Phase 1.5).
# Includes: /settings, /settings/api-keys (POST + GET masked),
# /settings/scanners (installed binaries) + /settings/scanners/config
# (persisted state) + PUT, /settings/ai-scanners (GET + POST).
# Duplicate GET /settings/scanners handler at line ~2064 of the
# pre-refactor file was consolidated.
from api.routes import settings as _settings_routes
api_router.include_router(_settings_routes.router)

# Report generation moved to api.routes.reports (Phase 1.5).
from api.routes import reports as _report_routes
api_router.include_router(_report_routes.router)

# Autofix: structured unified-diff fix generator with cache + git apply check.
from api.routes import autofix as _autofix_routes
api_router.include_router(_autofix_routes.router)

# Trend dashboard, owner breakdown, top-risk list, compliance evidence pack.
from api.routes import trends as _trend_routes
api_router.include_router(_trend_routes.router)

# Webhooks and Hybrid Local Runner Dispatch API (SIE compliance).
from api.routes import webhooks as _webhook_routes
api_router.include_router(_webhook_routes.router)

from api.routes import runners as _runner_routes
# Runner endpoints authenticate with enrollment / per-runner tokens instead.
public_router.include_router(_runner_routes.router)


# ============================================
# SCAN LIMITS ENDPOINT
# ============================================

@api_router.get("/scan-limits")
async def get_current_scan_limits():
    """
    Get current scan limits configuration.
    These limits help handle large repositories efficiently.

    Configure via environment variables:
    - SCAN_MAX_FILES_AI: Max files for AI analysis (default: 500)
    - SCAN_MAX_FILE_SIZE_KB: Max file size in KB (default: 500)
    - SCAN_MAX_REPO_SIZE_MB: Max repo size warning threshold (default: 500)
    - SCAN_SCANNER_TIMEOUT: Per-scanner timeout in seconds (default: 300)
    - SCAN_AI_SCANNER_TIMEOUT: AI scanner timeout in seconds (default: 600)
    - SCAN_CLONE_TIMEOUT: Git clone timeout in seconds (default: 600)
    - SCAN_TOTAL_TIMEOUT: Total scan timeout in seconds (default: 3600)
    - SCAN_MAX_VULNS_AI: Max vulnerabilities for AI analysis (default: 100)
    - SCAN_LLM_BATCH_SIZE: LLM processing batch size (default: 10)
    - SCAN_LLM_REQUEST_TIMEOUT: Per-LLM request timeout (default: 60)
    """
    limits = get_scan_limits()
    return {
        "file_limits": {
            "max_files_for_ai_scan": limits.max_files_for_ai_scan,
            "max_file_size_kb": limits.max_file_size_kb,
            "max_total_repo_size_mb": limits.max_total_repo_size_mb
        },
        "timeout_limits": {
            "scanner_timeout_seconds": limits.scanner_timeout,
            "ai_scanner_timeout_seconds": limits.ai_scanner_timeout,
            "clone_timeout_seconds": limits.clone_timeout,
            "total_scan_timeout_seconds": limits.total_scan_timeout
        },
        "llm_limits": {
            "max_vulnerabilities_for_ai_analysis": limits.max_vulnerabilities_for_ai_analysis,
            "batch_size": limits.llm_batch_size,
            "request_timeout_seconds": limits.llm_request_timeout,
            "max_code_snippet_chars": limits.max_code_snippet_chars,
            "max_description_chars": limits.max_description_chars
        },
        "priority_settings": {
            "prioritize_security_files": limits.prioritize_security_files,
            "skip_test_files_for_ai": limits.skip_test_files_for_ai,
            "skip_vendor_dirs": limits.skip_vendor_dirs
        }
    }


# Settings endpoints fully extracted to api.routes.settings (Phase 1.5).


# ============================================
# GNN Model Management Endpoints
# ============================================

@api_router.get("/model/status")
async def get_model_status():
    """
    Get GNN model and update service status

    Returns:
    - Model version and loading status
    - Update service status
    - Feedback collection stats
    """
    try:
        from engines.zero_day.model_manager import get_model_manager
        from engines.zero_day.model_updater import get_update_service

        model_manager = await get_model_manager()
        update_service = await get_update_service()

        return {
            "model": model_manager.get_status(),
            "update_service": update_service.get_status()
        }
    except Exception as e:
        logger.warning(f"Model status check failed: {e}")
        return {
            "model": {"model_loaded": False, "error": str(e)},
            "update_service": {"enabled": False}
        }


@api_router.post("/model/check-update")
async def check_model_update():
    """
    Manually trigger a model update check

    This will:
    1. Check the configured update source for new versions
    2. Download and install if a newer version is available
    3. Validate the new model before activation
    4. Automatically rollback if validation fails
    """
    try:
        from engines.zero_day.model_updater import get_update_service

        update_service = await get_update_service()
        result = await update_service.force_update()

        return {
            "success": True,
            "result": result
        }
    except Exception as e:
        logger.error(f"Model update check failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@api_router.post("/model/feedback")
async def submit_model_feedback(
    file_path: str,
    detected_vulns: list[str],
    confirmed_vulns: list[str] = [],
    false_positives: list[str] = [],
    missed_vulns: list[str] = []
):
    """
    Submit feedback on model detection results

    This feedback is used to improve future model versions.
    It does NOT trigger immediate retraining.

    - **file_path**: Path of the analyzed file
    - **detected_vulns**: Vulnerabilities the model detected
    - **confirmed_vulns**: Which detections were correct (true positives)
    - **false_positives**: Which detections were wrong
    - **missed_vulns**: Vulnerabilities the model should have found
    """
    try:
        from engines.zero_day.model_manager import get_model_manager

        model_manager = await get_model_manager()

        # We need the code content to hash it
        # In practice, this would come from the scan result
        code_placeholder = f"feedback_for_{file_path}"

        await model_manager.submit_feedback(
            code=code_placeholder,
            file_path=file_path,
            detected_vulns=detected_vulns,
            confirmed_vulns=confirmed_vulns,
            false_positives=false_positives,
            missed_vulns=missed_vulns
        )

        return {
            "success": True,
            "message": "Feedback recorded successfully",
            "feedback_count": model_manager.get_status().get('feedback_count', 0)
        }
    except Exception as e:
        logger.error(f"Feedback submission failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================
# Git Integration Endpoints
# ============================================

# Git integration list/connect/disconnect routes moved to
# api.routes.integrations (Phase 1.5). The `POST /repositories`
# handler that cross-writes to the main repositories collection stays
# below until the repository service is extracted.
from api.routes import integrations as _integration_routes
api_router.include_router(_integration_routes.router)


@api_router.post("/repositories")
async def add_repository(request: AddRepositoryRequest):
    """Add a repository for scanning (supports both public repos and private repos with tokens)"""
    try:
        # If marked as public, use public repository method (no auth needed)
        if request.is_public:
            result = await git_integration_service.add_public_repository(
                provider=request.provider,
                repo_url=request.repo_url,
                auto_scan=request.auto_scan,
                branch=request.branch,
                access_token=request.access_token
            )
        elif request.access_token:
            # Token provided directly - use it
            result = await git_integration_service.add_public_repository(
                provider=request.provider,
                repo_url=request.repo_url,
                auto_scan=request.auto_scan,
                branch=request.branch,
                access_token=request.access_token
            )
        else:
            # Private repo without token - use Git Integration's stored token
            result = await git_integration_service.add_repository(
                provider=request.provider,
                repo_url=request.repo_url,
                auto_scan=request.auto_scan,
                branch=request.branch
            )

        if not result["success"]:
            raise HTTPException(status_code=400, detail=result.get("error"))

        # Also add to the main repositories collection for Dashboard display
        repo_data = result.get("repository", {})
        if repo_data:
            main_repo = Repository(
                id=repo_data.get("repo_id"),
                name=repo_data.get("name"),
                url=repo_data.get("clone_url"),
                branch=repo_data.get("default_branch", "main"),
                security_score=None,
                access_token=request.access_token  # Store token if provided for private repos
            )
            doc = main_repo.model_dump()
            doc['created_at'] = doc['created_at'].isoformat()
            doc['provider'] = repo_data.get("provider")
            doc['full_name'] = repo_data.get("full_name")
            doc['added_via'] = repo_data.get("added_via", "git_integration")
            # Upsert to avoid duplicates
            await db.repositories.update_one(
                {"id": main_repo.id},
                {"$set": doc},
                upsert=True
            )

        return result
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error adding repository: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


# NOTE: Duplicate `remove_repository` handler removed — consolidated
# into api.routes.repositories.delete_repository.

class UnifiedScanRequest(BaseModel):
    """Request model for unified comprehensive scan"""
    # Scanner toggles
    enable_zero_day: bool = True
    enable_business_logic: bool = True
    enable_llm_security: bool = True
    enable_auth_scanner: bool = True
    enable_codeql: bool = True
    enable_docker: bool = False
    enable_iac: bool = False

    # Runtime testing
    enable_runtime_testing: bool = False
    base_url: Optional[str] = None
    auth_token: Optional[str] = None

    # LLM API keys
    openai_api_key: Optional[str] = None
    anthropic_api_key: Optional[str] = None

    # Docker images
    docker_images: List[str] = []

    # IaC directories
    terraform_dirs: List[str] = []
    kubernetes_dirs: List[str] = []

    # Language detection
    language: Optional[str] = None


@api_router.post("/repositories/{repo_id}/unified-scan")
async def unified_scan_repository(repo_id: str, config: UnifiedScanRequest, background_tasks: BackgroundTasks):
    """
    Run comprehensive unified security scan with all AI-powered scanners
    """
    from engines.unified_scanner import UnifiedSecurityScanner, UnifiedScanConfig

    try:
        # Get repository details
        repo = await db.repositories.find_one({"id": repo_id})
        if not repo:
            raise HTTPException(status_code=404, detail="Repository not found")

        # Clone to temporary directory
        import tempfile
        temp_dir = tempfile.mkdtemp(prefix="fortknox_unified_scan_")

        clone_result = await git_integration_service.clone_repository(
            repo_id=repo_id,
            target_dir=temp_dir,
            branch=repo.get("branch", "main")
        )

        if not clone_result["success"]:
            shutil.rmtree(temp_dir, ignore_errors=True)
            raise HTTPException(status_code=400, detail=clone_result.get("error"))

        # Update scan status
        await db.repositories.update_one(
            {"id": repo_id},
            {"$set": {"scan_status": "running"}}
        )

        # Prepare scan configuration
        scan_config = UnifiedScanConfig(
            repo_path=temp_dir,
            language=config.language,
            enable_zero_day=config.enable_zero_day,
            enable_business_logic=config.enable_business_logic,
            enable_llm_security=config.enable_llm_security,
            enable_auth_scanner=config.enable_auth_scanner,
            enable_codeql=config.enable_codeql,
            enable_docker=config.enable_docker,
            enable_iac=config.enable_iac,
            enable_runtime_testing=config.enable_runtime_testing,
            base_url=config.base_url,
            auth_headers={"Authorization": f"Bearer {config.auth_token}"} if config.auth_token else None,
            llm_api_keys={
                "openai": config.openai_api_key,
                "anthropic": config.anthropic_api_key
            } if config.openai_api_key or config.anthropic_api_key else None,
            docker_images=config.docker_images,
            terraform_dirs=config.terraform_dirs,
            kubernetes_dirs=config.kubernetes_dirs
        )

        # Run unified scan
        scanner = UnifiedSecurityScanner(scan_config)
        scan_results = await scanner.run_comprehensive_scan()

        # Generate consolidated report
        report = scanner.generate_consolidated_report()

        # Store scan results
        scan_id = str(uuid.uuid4())
        scan_document = {
            "id": scan_id,
            "repo_id": repo_id,
            "timestamp": datetime.now(timezone.utc),
            "config": config.model_dump(),
            "results": report,
            "raw_findings": {
                "zero_day": [f.__dict__ for f in scan_results.zero_day_findings] if hasattr(scan_results.zero_day_findings[0] if scan_results.zero_day_findings else None, '__dict__') else scan_results.zero_day_findings,
                "business_logic": [f.__dict__ for f in scan_results.business_logic_findings] if hasattr(scan_results.business_logic_findings[0] if scan_results.business_logic_findings else None, '__dict__') else scan_results.business_logic_findings,
                "llm": [f.model_dump() if hasattr(f, 'model_dump') else f.__dict__ for f in scan_results.llm_findings],
                "auth": [f.__dict__ for f in scan_results.auth_findings] if hasattr(scan_results.auth_findings[0] if scan_results.auth_findings else None, '__dict__') else scan_results.auth_findings,
                "codeql": [f.__dict__ for f in scan_results.codeql_findings] if hasattr(scan_results.codeql_findings[0] if scan_results.codeql_findings else None, '__dict__') else scan_results.codeql_findings,
                "docker": [f.__dict__ for f in scan_results.docker_findings] if hasattr(scan_results.docker_findings[0] if scan_results.docker_findings else None, '__dict__') else scan_results.docker_findings,
                "iac": [f.__dict__ for f in scan_results.iac_findings] if hasattr(scan_results.iac_findings[0] if scan_results.iac_findings else None, '__dict__') else scan_results.iac_findings,
            }
        }

        await db.unified_scans.insert_one(scan_document)

        # Update repository with scan results
        await db.repositories.update_one(
            {"id": repo_id},
            {
                "$set": {
                    "last_scan": datetime.now(timezone.utc).isoformat(),
                    "scan_status": "completed",
                    "vulnerabilities_count": scan_results.total_vulnerabilities,
                    "critical_count": scan_results.critical_count,
                    "high_count": scan_results.high_count,
                    "security_score": max(0, 100 - report["risk_score"])
                }
            }
        )

        # Clean up temporary directory
        shutil.rmtree(temp_dir, ignore_errors=True)

        return {
            "success": True,
            "scan_id": scan_id,
            "report": report,
            "message": f"Comprehensive scan completed. Found {scan_results.total_vulnerabilities} vulnerabilities."
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error in unified scan: {str(e)}", exc_info=True)
        await db.repositories.update_one(
            {"id": repo_id},
            {"$set": {"scan_status": "failed"}}
        )
        raise HTTPException(status_code=500, detail=str(e))


@api_router.get("/repositories/{repo_id}/latest-scan")
async def get_latest_scan(repo_id: str):
    """Get latest unified scan results for a repository"""
    try:
        scan = await db.unified_scans.find_one(
            {"repo_id": repo_id},
            sort=[("timestamp", -1)]
        )

        if not scan:
            raise HTTPException(status_code=404, detail="No scan results found")

        # Remove MongoDB _id field
        scan.pop("_id", None)

        return scan["results"]

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error fetching latest scan: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


@api_router.post("/repositories/{repo_id}/scan")
async def scan_repository(repo_id: str, branch: str = None):
    """Clone and scan a repository (legacy endpoint)"""
    import tempfile
    import shutil

    try:
        # Clone to temporary directory
        temp_dir = tempfile.mkdtemp(prefix="fortknox_scan_")

        clone_result = await git_integration_service.clone_repository(
            repo_id=repo_id,
            target_dir=temp_dir,
            branch=branch
        )

        if not clone_result["success"]:
            shutil.rmtree(temp_dir, ignore_errors=True)
            raise HTTPException(status_code=400, detail=clone_result.get("error"))

        # The actual scanning would be triggered here
        # For now, return the cloned path for manual scanning
        return {
            "success": True,
            "message": f"Repository cloned to {temp_dir}",
            "path": temp_dir,
            "branch": clone_result.get("branch"),
            "note": "Use /repositories/{repo_id}/unified-scan for comprehensive AI-powered scanning"
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error scanning repository: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


# Include the routers in the main app
app.include_router(public_router)
app.include_router(api_router)

# /api/v1/* is an alias of /api/* (SIE §7): one route table, two prefixes.
from api.versioning import ApiV1AliasMiddleware  # noqa: E402
app.add_middleware(ApiV1AliasMiddleware)


def _cors_origins() -> list[str]:
    """Explicit allowlist. ``*`` is refused because credentials are enabled:
    Starlette would then reflect ANY origin, letting any website make
    authenticated calls with the user's session cookie."""
    origins = [o.strip() for o in os.environ.get("CORS_ORIGINS", "http://localhost:3000").split(",") if o.strip()]
    if "*" in origins:
        logger.error("CORS_ORIGINS='*' is not allowed with credentials; falling back to http://localhost:3000")
        origins = [o for o in origins if o != "*"] or ["http://localhost:3000"]
    return origins


app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=_cors_origins(),
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Request-ID", "Idempotency-Key"],
)

# MongoDB shutdown is now handled by the lifespan context manager above
