"""Running methods for the Java engine: parameters, constructors and same-project calls."""

from __future__ import annotations

import functools
from dataclasses import dataclass, field
from typing import Any

from . import java_model as m
from .java_names import simple_type
from .values import CLEAN, UNKNOWN, Val, join

_MAX_DEPTH = 6


@dataclass
class Frame:
    returns: list[Val] = field(default_factory=list)
    locals: set[str] = field(default_factory=set)
    exits: list[dict[str, Val]] = field(default_factory=list)  # shared state at each return
    own_object: bool = False  # called on ``this``


class MethodsMixin:
    """Requires the state ``JavaFlow`` sets up, plus walk, statics, shared_state and forget_statics."""

    env: dict[str, Val]

    # ------------------------------------------------------------- methods
    def _param_vals(self, method: Any, args: list[Val] | None) -> dict[str, Val]:
        params = method.child_by_field_name("parameters")
        out: dict[str, Val] = {}
        if params is None:
            return out
        decls = [p for p in params.named_children if p.type in {"formal_parameter", "spread_parameter"}]
        for i, p in enumerate(decls):
            name = self.text(p.child_by_field_name("name")) or self.text(p.named_children[-1])
            ptype = self.text(p.child_by_field_name("type"))
            if args is not None and i < len(args):
                out[name] = args[i]
            elif any(t in ptype for t in m.REQUEST_TYPES):
                out[name] = Val(kind="request")
            elif any(t in ptype for t in m.RESPONSE_TYPES):
                out[name] = Val(kind="response")
            elif simple_type(ptype) in m.CLEAN_PARAM_TYPES and not self.has_local_class(simple_type(ptype)):
                out[name] = CLEAN
            else:
                out[name] = UNKNOWN
        return out

    def _export_fields(self, capture: dict[str, Val]) -> None:
        """Constructor: hand back field state (``this.x`` and bare ``x``)."""
        for k, v in self.env.items():
            name = k[5:] if k.startswith("this.") else k
            if k.startswith("this.") or k in self.field_names:
                capture[name] = v

    def run_method(
        self,
        method: Any,
        args: list[Val] | None = None,
        *,
        src: bytes | None = None,
        path: str | None = None,
        inherit: dict[str, Val] | None = None,
        capture: dict[str, Val] | None = None,
        own_object: bool = False,
    ) -> Val:
        body = method.child_by_field_name("body")
        if body is None:
            return UNKNOWN
        saved_env, saved_ctx = self.env, self.file_context()
        if path is not None and path != self.path and self.project is not None:
            # Entering another file: its source, methods, classes and constant
            # fields must be in scope, not the caller's.
            self._set_context(self.project.context_for(path))
        # Same-class calls see the caller's field state (``this.x`` / bare
        # field names): a field set in bad() and read in badSink() must flow.
        params = self._param_vals(method, args)
        self.env = {**(inherit or {}), **(self.statics() if self.call_stack else {}), **params}
        self.frames.append(Frame(locals=set(params), own_object=own_object))
        self.call_stack.append(self.ident(method))
        self.walked_methods.add(self.ident(method))
        try:
            self.walk(body)
            if capture is not None:
                self._export_fields(capture)
        finally:
            state = self.shared_state(own_object)
            frame = self.frames.pop()
            self.call_stack.pop()
            ends = [*frame.exits, state]
            self.env = saved_env
            self._set_context(saved_ctx)
            hidden = self.frames[-1].locals if self.frames else set()
            for key in {k for end in ends for k in end} - hidden if self.call_stack else ():
                before = saved_env.get(key, UNKNOWN)
                self.env[key] = functools.reduce(join, [end.get(key, before) for end in ends])
        if not frame.returns:
            return CLEAN
        out = frame.returns[0]
        for r in frame.returns[1:]:
            out = join(out, r)
        return out

    def construct(self, cls: str, args: list[Val]) -> dict[str, Val] | None:
        """Run ``cls``'s constructor with ``args``; return its field state."""
        if self.project is not None and cls not in self.local_classes:
            ctors = [(c, p) for c, _, p in self.project.methods(cls, cls) if self._arity(c) == len(args)]
        else:
            ctors = [
                (c, None)
                for c in self.methods.get(cls, [])
                if c.type == "constructor_declaration" and self._arity(c) == len(args)
            ]
        if not ctors and not args:
            return {}  # default constructor: nothing stored yet
        if len(ctors) != 1 or len(self.call_stack) >= _MAX_DEPTH:
            self.forget_statics()
            return None  # none / overloaded / too deep: field state unknown
        fields: dict[str, Val] = {}
        self.run_method(ctors[0][0], args, path=ctors[0][1], capture=fields)
        return fields

    def call_local(
        self,
        name: str,
        args: list[Val],
        node: Any,
        cls: str | None = None,
        receiver_fields: dict[str, Val] | None = None,
    ) -> Val | None:
        external = cls is not None and cls not in self.local_classes and self.project is not None
        if external:
            targets = [
                (c, src, path)
                for c, src, path in self.project.methods(cls, name)
                if self._arity(c) == len(args)
            ]
        else:
            targets = [(c, None, None) for c in self.methods.get(name, []) if self._arity(c) == len(args)]
        if not targets:
            return None
        if len(self.call_stack) >= _MAX_DEPTH or any(
            (p or self.path, c.start_byte) in self.call_stack for c, _, p in targets
        ):
            self.uncertain = True
            return UNKNOWN
        if receiver_fields is not None:
            inherit = dict(receiver_fields)  # method on an object we constructed
        else:
            inherit = (
                None
                if external
                else {k: v for k, v in self.env.items() if k in self.field_names or k.startswith("this.")}
            )
        result = None
        for cand, src, path in targets:
            own = receiver_fields is None and not external
            ret = self.run_method(cand, args, src=src, path=path, inherit=inherit, own_object=own)
            result = ret if result is None else join(result, ret)
        return result

    def _arity(self, method: Any) -> int:
        params = method.child_by_field_name("parameters")
        return 0 if params is None else sum(p.type == "formal_parameter" for p in params.named_children)


__all__ = ["Frame", "MethodsMixin"]
