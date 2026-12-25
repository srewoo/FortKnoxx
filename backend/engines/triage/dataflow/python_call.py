"""Call handling for the Python dataflow verifier: sinks, sanitizers, results."""

from __future__ import annotations

from typing import Any

from . import python_model as pm
from .escaping_context import leans_on_sanitizer
from .python_results import Args, ResultMixin
from .values import NO_CONST, UNKNOWN, ListModel, MapModel, Taint, Val, combine, join

_KEEP_EXACT = frozenset({"append", "copy", "index", "count", "get", "items", "values", "keys", "join"})


class CallMixin(ResultMixin):
    family: str
    target_row: int
    end_row: int
    sink_taints: list[Taint]
    uncertain: bool
    env: dict[str, Val]
    escaped_sink: bool = False  # some sink input is only safe because it was escaped
    session: Any = None  # cross-file helper resolution (python_eval.Session)

    def _args(self, node: Any) -> Args:
        out = Args()
        if node is None:
            return out
        if node.type != "argument_list":  # bare generator expression argument
            self.eval(node)  # ``any(parts.append(v) for v in x)`` still writes
            out.star = True
            return out
        for child in node.named_children:
            if child.type == "keyword_argument":
                name = self.text(child.child_by_field_name("name"))
                out.kw[name] = self.eval(child.child_by_field_name("value"))
                out.kw_nodes[name] = child.child_by_field_name("value")
            elif child.type in {"list_splat", "dictionary_splat"}:
                self.eval_all(list(child.named_children))
                out.star = True
            elif child.type == "comment":
                continue
            else:
                out.pos.append(self.eval(child))
                out.pos_nodes.append(child)
        return out

    def _in_target(self, node: Any) -> bool:
        return node.start_point[0] <= self.end_row and node.end_point[0] >= self.target_row

    def _e_call(self, node: Any) -> Val:
        fn = node.child_by_field_name("function")
        names = self.names_of(fn)
        is_method = fn.type == "attribute"
        last = self.text(fn.child_by_field_name("attribute")) if is_method else self.text(fn)
        obj = fn.child_by_field_name("object") if is_method else None
        recv = self.eval(obj) if obj is not None else None
        if fn.type not in {"identifier", "attribute"}:
            self.eval(fn)  # ``partial(parts.append, x)()``: the callee runs code too
        args = self._args(node.child_by_field_name("arguments"))
        if recv is not None:
            self._touch_receiver(recv, self.text(obj) if obj.type == "identifier" else None, last, args)
        sink_hit = False
        if self._in_target(node):
            sink_hit = self._record_sink(fn, names, last, args)
        if last in pm.DYNAMIC_NAMES and not is_method and not sink_hit:
            self.uncertain = True  # exec/eval/globals() can rebind any local
        if self.session is not None and names:
            helped = self.session.call(self, names[0], args, node)
            if helped is not None:
                # a project function that merely looks like a sink proves nothing
                self.uncertain = self.uncertain or sink_hit
                return helped
        return self._call_result(names, last, recv, args)

    # ------------------------------------------------------------- sinks
    def _is_sink(self, fn: Any, names: list[str], last: str) -> bool:
        fam = self.family
        if any(n in pm.SINK_NAMES.get(fam, ()) for n in names):
            return True
        if fam == "injection.command":
            return any(n.startswith(("subprocess.", "os.exec", "os.spawn")) for n in names)
        if fn.type != "attribute" or last not in pm.SINK_METHODS.get(fam, ()):
            return False
        if fam != "ssrf":
            return True
        obj = fn.child_by_field_name("object")
        owner_node = obj.child_by_field_name("function") if obj.type == "call" else obj
        owner = self.dotted(owner_node) or ""
        return owner.split(".")[-1].lower() in pm.HTTP_RECEIVERS or "Session" in owner or "Client" in owner

    def _record_sink(self, fn: Any, names: list[str], last: str, a: Args) -> bool:
        if not self._is_sink(fn, names, last):
            return False
        fam = self.family
        if self.real_name(names) in pm.ALWAYS_SAFE.get(fam, ()):
            self.sink_taints.append(Taint.CLEAN)
            return True
        chosen = self._sink_inputs(fam, names, last, a)
        if chosen is None:
            chosen = [UNKNOWN]
        elif a.star and chosen:
            chosen = [*chosen, UNKNOWN]
        self._add_sink(chosen)
        return True

    def _add_sink(self, inputs: list[Val]) -> None:
        self.sink_taints.append(max((v.dangerous_for(self.family) for v in inputs), default=Taint.CLEAN))
        self.escaped_sink = self.escaped_sink or any(leans_on_sanitizer(v, self.family) for v in inputs)

    def _sink_inputs(self, fam: str, names: list[str], last: str, a: Args) -> list[Val] | None:
        kws = pm.SINK_KEYWORDS.get(fam, ())
        if fam == "injection.command":
            return self._command_inputs(names, a)
        if fam == "deserialization" and (
            self.real_name(names) in pm.SAFE_DESERIALIZERS or self._safe_yaml_loader(names, a)
        ):
            return []
        if fam == "path_traversal":
            return [a.pos[0]] if "send_from_directory" in last and a.pos else a.every()
        if fam == "xss":
            return a.every()
        first = a.pick(1, "url") if fam == "ssrf" and last == "request" else a.pick(0, *kws)
        return None if first is None else [first]

    def _safe_yaml_loader(self, names: list[str], a: Args) -> bool:
        if not any(n in {"yaml.load", "yaml.load_all"} for n in names):
            return False
        node = a.kw_nodes.get("Loader") or (a.pos_nodes[1] if len(a.pos_nodes) > 1 else None)
        return node is not None and self.real_name(self.names_of(node)) in pm.SAFE_YAML_LOADERS

    def _command_inputs(self, names: list[str], a: Args) -> list[Val]:
        if not any(n.startswith("subprocess.") for n in names):
            return a.every()
        shell = a.kw.get("shell")
        first = a.pick(0, "args")
        argv_form = (
            (shell is not None and shell.const is False or shell is None)
            and first is not None
            and isinstance(first.container, ListModel)
            and first.container.exact
        )
        if argv_form and first.container.items:  # type: ignore[union-attr]
            items = first.container.items  # type: ignore[union-attr]
            # No shell: only argv[0] can inject a command, but tainted later
            # elements are still argument injection (CWE-88, e.g. ``git clone
            # --upload-pack=...``) -> keep those findings (UNKNOWN), never refute.
            risky = any(v.dangerous_for(self.family) != Taint.CLEAN for v in items[1:])
            return [items[0], *([UNKNOWN] if risky else [])]
        return a.every()

    def _touch_receiver(self, recv: Val, name: str | None, last: str, a: Args) -> None:
        model = recv.container
        if last in pm.MUTATORS:
            incoming = combine(a.every()) if (a.star or last != "append") else a.pos[0] if a.pos else UNKNOWN
            if isinstance(model, ListModel):
                model.add(incoming)
                model.exact = model.exact and last == "append" and not a.star
            elif isinstance(model, MapModel):
                model.put(NO_CONST, incoming.flat())
            else:
                self._taint_variable(name, incoming)
        elif isinstance(model, ListModel) and last not in _KEEP_EXACT:
            model.exact = False

    def _taint_variable(self, name: str | None, incoming: Val) -> None:
        if name is not None and name in self.env:
            self._replace(name, join(self.env[name], incoming.flat()))

    def _escape_inner(self, vals: list[Val]) -> None:
        """A shallow copy shares the lists and dicts held inside these containers."""
        for model in (v.container for v in vals if v.container is not None):
            self._escape(list(model.items if isinstance(model, ListModel) else model.entries.values()))

    def _escape(self, vals: list[Val]) -> None:
        """An unknown callee may mutate any container it is handed, and those inside it."""
        pending, seen = list(vals), set()
        while pending:
            model = pending.pop().container
            if model is None or id(model) in seen:
                continue
            seen.add(id(model))
            if isinstance(model, ListModel):
                pending.extend(model.items)
                model.add(UNKNOWN)
                model.exact = False
            else:
                pending.extend(model.entries.values())
                model.put(NO_CONST, UNKNOWN)
