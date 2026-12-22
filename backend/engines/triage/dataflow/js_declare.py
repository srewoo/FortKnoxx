"""First pass over a file: declare every name and record how it is defined."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from .js_scope import FUNCTION_TYPES, Binding, Def, ScopeBase, unwrap


class DeclareMixin(ScopeBase):
    def bind_pattern(self, pat: Any, scope: Any, kind: str, spec: Def) -> list[Binding]:
        """Declare every name in ``pat``; each remembers its path into the value."""
        t = pat.type
        if t in {"identifier", "shorthand_property_identifier_pattern"}:
            binding = self.declare(scope, self.text(pat), kind)
            binding.defs.append(spec)
            return [binding]
        if t in {"object_pattern", "array_pattern"}:
            out: list[Binding] = []
            for child in pat.named_children:
                out += self._pattern_child(child, scope, kind, spec, t)
            return out
        if t in {"assignment_pattern", "object_assignment_pattern"}:
            inner = replace(spec, default=pat.child_by_field_name("right"))
            left = pat.child_by_field_name("left")
            if t == "object_assignment_pattern":
                inner = replace(inner, path=(*spec.path, self.text(left)))
            return self.bind_pattern(left, scope, kind, inner)
        if t == "rest_pattern" and pat.named_children:
            return self.bind_pattern(pat.named_children[0], scope, kind, spec)
        return []

    def _pattern_child(self, child: Any, scope: Any, kind: str, spec: Def, parent: str) -> list[Binding]:
        if parent == "array_pattern":
            return self.bind_pattern(child, scope, kind, replace(spec, path=(*spec.path, None)))
        if child.type == "pair_pattern":
            key = child.child_by_field_name("key")
            name = None if key.type == "computed_property_name" else self.text(key).strip("\"'")
            value = child.child_by_field_name("value")
            return self.bind_pattern(value, scope, kind, replace(spec, path=(*spec.path, name)))
        if child.type == "shorthand_property_identifier_pattern":
            spec = replace(spec, path=(*spec.path, self.text(child)))
        return self.bind_pattern(child, scope, kind, spec)

    # ------------------------------------------------------------ statements
    def declare_node(self, node: Any) -> None:
        handler = getattr(self, "_d_" + node.type, None)
        if handler is not None:
            handler(node)
        if node.type in FUNCTION_TYPES:
            self._params(node)

    def _d_variable_declarator(self, node: Any) -> None:
        parent = node.parent
        kind = "var" if parent.type == "variable_declaration" else self.text(parent.children[0])
        scope = self.scope_of(node, function_only=kind == "var")
        value = node.child_by_field_name("value")
        ambient = parent.parent is not None and parent.parent.type == "ambient_declaration"
        spec = Def("value", value) if value is not None else Def("unknown" if ambient else "undefined")
        found = self.bind_pattern(node.child_by_field_name("name"), scope, kind, spec)
        module = self.require_of(value)
        member = unwrap(value)
        export = None
        if module is None and member is not None and member.type == "member_expression":
            module = self.require_of(member.child_by_field_name("object"))
            export = self.text(member.child_by_field_name("property"))
        if module is None:
            return
        self.is_module = True
        for binding in found:
            steps = [s for d in binding.defs for s in d.path if s]
            binding.origin = (module, export or (steps[0] if steps else None))

    def _d_function_declaration(self, node: Any) -> None:
        name = node.child_by_field_name("name")
        if name is not None:
            self.declare(self.scope_of(node), self.text(name), "function").defs.append(Def("value", node))

    _d_generator_function_declaration = _d_function_declaration

    def _d_function_expression(self, node: Any) -> None:
        name = node.child_by_field_name("name")
        if name is not None:
            self.declare(node, self.text(name), "function")

    _d_function = _d_function_expression

    def _d_class(self, node: Any) -> None:
        name = node.child_by_field_name("name")
        if name is not None:
            self.declare(node, self.text(name), "class")

    def _d_class_declaration(self, node: Any) -> None:
        name = node.child_by_field_name("name")
        if name is not None:
            self.declare(self.scope_of(node), self.text(name), "class")

    _d_enum_declaration = _d_class_declaration
    _d_abstract_class_declaration = _d_class_declaration

    def _d_catch_clause(self, node: Any) -> None:
        param = node.child_by_field_name("parameter")
        if param is not None:
            self.bind_pattern(param, node, "let", Def("unknown"))

    def _d_for_in_statement(self, node: Any) -> None:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if node.child_by_field_name("kind") is None:
            return  # assignment to an outer variable: handled by the reference pass
        op = self.text(node.child_by_field_name("operator"))
        kind = self.text(node.child_by_field_name("kind"))
        scope = self.scope_of(node, function_only=True) if kind == "var" else node
        self.bind_pattern(left, scope, kind, Def("elem" if op == "of" else "keys", right))

    def _d_import_statement(self, node: Any) -> None:
        self.is_module = True
        source = self.string_value(node.child_by_field_name("source"))
        for child in node.named_children:
            if child.type == "import_require_clause":
                module = self.string_value(child.child_by_field_name("source"))
                self._import_name(child.named_children[0], module, None)
            if child.type != "import_clause" or source is None:
                continue
            for part in child.named_children:
                if part.type == "identifier":
                    self._import_name(part, source, "default")
                elif part.type == "namespace_import":
                    self._import_name(part.named_children[-1], source, None)
                else:
                    self._named_imports(part, source)

    def _named_imports(self, node: Any, source: str) -> None:
        for spec in node.named_children:
            if spec.type == "import_specifier":
                name = spec.child_by_field_name("name")
                alias = spec.child_by_field_name("alias") or name
                self._import_name(alias, source, self.text(name))

    def _import_name(self, ident: Any, module: str | None, export: str | None) -> None:
        binding = self.declare(self.root, self.text(ident), "import")
        binding.origin = (module or "", export)

    def _d_export_statement(self, node: Any) -> None:
        self.is_module = True

    # ------------------------------------------------------------ parameters
    def _params(self, fn: Any) -> None:
        single = fn.child_by_field_name("parameter")
        params = fn.child_by_field_name("parameters")
        nodes = [single] if single is not None else list(params.named_children) if params else []
        nodes = [p for p in nodes if p.type != "comment"]
        for index, param in enumerate(nodes):
            pattern = param.child_by_field_name("pattern") or param
            spec = Def("param", fn=fn, index=index, param=param)
            default = param.child_by_field_name("value")
            if default is not None:
                spec = replace(spec, default=default)
            self.bind_pattern(pattern, fn, "param", spec)
