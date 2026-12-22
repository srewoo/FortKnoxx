"""Turn a recognised sink (call, assignment, JSX attribute) into input values."""

from __future__ import annotations

from typing import Any

from . import js_sinks as sk
from .js_scope import unwrap
from .js_values import mix
from .values import CLEAN, UNKNOWN, Taint, Val


class InputsMixin:
    family: str

    def call_inputs(self, node: Any, mode: str) -> list[Val] | None:
        """Values the sink consumes; ``None`` when it takes no data at all."""
        args = node.child_by_field_name("arguments")
        if args is None:
            return None
        if args.type == "template_string":
            return [UNKNOWN]
        nodes = self.arguments(node)
        if any(a.type == "spread_element" for a in nodes):
            return [UNKNOWN, *(self.eval(a) for a in nodes)]
        if not nodes:
            return None
        return getattr(self, "_in_" + mode)(nodes)

    def _data(self, nodes: list[Any]) -> list[Val]:
        """Evaluate, leaving out callback literals."""
        literal = {"arrow_function", "function_expression", "function"}
        return [self.eval(n) for n in nodes if unwrap(n).type not in literal]

    def _in_all(self, nodes: list[Any]) -> list[Val]:
        return self._data(nodes) or [UNKNOWN]  # only callbacks: nothing to judge

    def _in_first(self, nodes: list[Any]) -> list[Val]:
        return [self.eval(nodes[0])]

    def _in_paths(self, nodes: list[Any]) -> list[Val]:
        return [self.eval(n) for n in nodes[:2]]

    def _in_index1(self, nodes: list[Any]) -> list[Val]:
        return [self.eval(nodes[1])] if len(nodes) > 1 else [UNKNOWN]

    def _in_code_first(self, nodes: list[Any]) -> list[Val]:
        val = self.eval(nodes[0])
        if val.kind == "function":
            return [CLEAN]  # a function reference is not evaluated as source text
        return [val]

    def _in_sql(self, nodes: list[Any]) -> list[Val]:
        val = self.eval(nodes[0])
        if val.fields is not None:
            text = [v for k, v in val.fields.items() if k in {"sql", "text"}]
            if text:
                return text
        return [val]

    def _in_url(self, nodes: list[Any]) -> list[Val]:
        val = self.eval(nodes[0])
        if val.fields is None:
            return [val]
        picked = [v for k, v in val.fields.items() if k in {"url", "uri", "baseURL", "host", "hostname"}]
        if "url" in val.fields or "uri" in val.fields:
            return picked
        return [val]

    def _in_command(self, nodes: list[Any]) -> list[Val]:
        return [self.eval(nodes[0])]

    def _in_argv(self, nodes: list[Any]) -> list[Val]:
        data = self._data(nodes)
        if not data:
            return [UNKNOWN]
        binary, rest = data[0], data[1:]
        options = next((v for v in rest if v.fields is not None and "shell" in v.fields), None)
        shell = options is not None and options.fields["shell"].const is not False
        opaque = any(v.kind != "container" for v in rest)
        name = binary.const.rsplit("/", 1)[-1] if isinstance(binary.const, str) else None
        if shell or name in sk.SHELLS:
            return data
        risky = opaque or any(v.dangerous_for(self.family) != Taint.CLEAN for v in rest)
        # CWE-88: without a shell a tainted element is still argument injection.
        return [binary, *([UNKNOWN] if risky else [])]

    # ------------------------------------------------------- non-call sinks
    def assignment_inputs(self, node: Any) -> list[Val] | None:
        left = unwrap(node.child_by_field_name("left"))
        text = self.text(left).replace("?.", ".")
        prop = ""
        if left.type == "member_expression":
            prop = self.text(left.child_by_field_name("property"))
        html = self.family == "xss" and (
            prop in sk.HTML_PROPERTIES or text in {"ctx.body", "ctx.response.body"}
        )
        location = text in {"location", "window.location", "document.location"} or text.endswith(
            "location.href"
        )
        if not html and not (self.family == "open_redirect" and location):
            return None
        return [self.eval(node.child_by_field_name("right"))]

    def jsx_inputs(self, node: Any) -> list[Val] | None:
        parts = node.named_children
        if self.family != "xss" or len(parts) < 2 or self.text(parts[0]) != "dangerouslySetInnerHTML":
            return None
        if parts[1].type != "jsx_expression" or not parts[1].named_children:
            return [UNKNOWN]
        val = self.eval(parts[1].named_children[0])
        return [mix([self.member(val, "__html")])]
