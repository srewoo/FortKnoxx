"""Interactive & non-interactive `fortknoxx onboard` CLI wizard."""

from __future__ import annotations

import argparse
import os
import secrets
from collections.abc import Sequence
from pathlib import Path

from cryptography.fernet import Fernet

_SUPPORTED_PROVIDERS = ("anthropic", "openai", "gemini", "openrouter", "litellm", "ollama")

_PROVIDER_KEY_ENV = {
    "anthropic": "ANTHROPIC_API_KEY",
    "openai": "OPENAI_API_KEY",
    "gemini": "GEMINI_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
    "litellm": "LITELLM_API_KEY",
    "ollama": "OLLAMA_BASE_URL",
}


def build_env_content(
    *,
    provider: str,
    model: str,
    api_key: str,
    mongo_url: str = "mongodb://localhost:27017",
    db_name: str = "fortknox_db",
) -> str:
    jwt_secret = secrets.token_hex(32)
    fernet_key = Fernet.generate_key().decode("ascii")
    mcp_pat = f"fk_pat_{secrets.token_urlsafe(24)}"
    key_var = _PROVIDER_KEY_ENV.get(provider.lower(), "OPENAI_API_KEY")

    lines = [
        f"MONGO_URL={mongo_url}",
        f"DB_NAME={db_name}",
        f"JWT_SECRET_KEY={jwt_secret}",
        f"ENCRYPTION_MASTER_KEY={fernet_key}",
        f"FORTKNOXX_LLM_PROVIDER={provider.lower()}",
        f"FORTKNOXX_LLM_MODEL={model}",
        f"{key_var}={api_key}",
        f"FORTKNOXX_PAT={mcp_pat}",
    ]
    return "\n".join(lines) + "\n"


def write_onboard_env(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="fortknoxx-onboard", description="FortKnoxx onboarding wizard")
    parser.add_argument("--env-file", default=".env", help="Target .env path")
    parser.add_argument("--provider", choices=_SUPPORTED_PROVIDERS, default=None)
    parser.add_argument("--model", default=None)
    parser.add_argument("--api-key", default=None)
    parser.add_argument("--non-interactive", action="store_true")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    if args.non_interactive:
        provider = args.provider or "ollama"
        model = args.model or ("llama3.1" if provider == "ollama" else "claude-3-5-sonnet-latest")
        api_key = args.api_key or ("http://localhost:11434" if provider == "ollama" else "")
    else:
        provider = args.provider or (input(f"LLM Provider {_SUPPORTED_PROVIDERS} [anthropic]: ").strip() or "anthropic")
        model = args.model or (input("Default Model [claude-3-5-sonnet-latest]: ").strip() or "claude-3-5-sonnet-latest")
        api_key = args.api_key or input(f"Value for {_PROVIDER_KEY_ENV.get(provider, 'API_KEY')}: ").strip()

    content = build_env_content(provider=provider, model=model, api_key=api_key)
    out = write_onboard_env(Path(args.env_file), content)
    print(f"Wrote FortKnoxx configuration to {out} (mode 0600)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
