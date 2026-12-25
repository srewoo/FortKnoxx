"""Writes a ZAP Automation Framework plan as YAML."""

from __future__ import annotations

from typing import Any


def render_yaml(plan: dict[str, Any]) -> str:
    """Serialise the plan to YAML.

    Inlined to avoid a hard PyYAML dep in the scanner module — falls
    back to a hand-rolled emitter if PyYAML is missing. The dict shape
    we produce is small and predictable enough that the fallback is
    trustworthy.
    """
    try:
        import yaml
    except ImportError:
        return _hand_render(plan)
    return yaml.safe_dump(plan, sort_keys=False, default_flow_style=False)


def _hand_render(value: Any, indent: int = 0) -> str:
    pad = "  " * indent
    if isinstance(value, dict):
        out = []
        for k, v in value.items():
            if isinstance(v, dict | list):
                out.append(f"{pad}{k}:\n{_hand_render(v, indent + 1)}")
            else:
                out.append(f"{pad}{k}: {_scalar(v)}")
        return "\n".join(out)
    if isinstance(value, list):
        if not value:
            return f"{pad}[]"
        out = []
        for item in value:
            if isinstance(item, dict | list):
                rendered = _hand_render(item, indent + 1)
                # First key under "- " inline; rest indented.
                first_line, _, rest = rendered.partition("\n")
                out.append(f"{pad}- {first_line.lstrip()}")
                if rest:
                    out.append(rest)
            else:
                out.append(f"{pad}- {_scalar(item)}")
        return "\n".join(out)
    return f"{pad}{_scalar(value)}"


def _scalar(value: Any) -> str:
    if value is None:
        return '""'
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return str(value)
    s = str(value)
    if any(ch in s for ch in ":#\n") or s.strip() != s:
        return '"' + s.replace('"', '\\"') + '"'
    return s
