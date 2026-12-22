"""``var`` and ``const`` declarations and zero values."""

from __future__ import annotations

from typing import Any

from .go_nodes import field, named, text
from .go_values import CLEAN, Cell, Val, fresh, join
from .values import Taint

_REFERENCE_TYPES = frozenset(
    {
        "slice_type",
        "array_type",
        "map_type",
        "struct_type",
        "pointer_type",
        "interface_type",
        "channel_type",
    }
)


class DeclMixin:
    def _s_var_declaration(self, node: Any) -> bool:
        specs = named(node)
        if specs and specs[0].type == "var_spec_list":
            specs = named(specs[0])
        for spec in specs:
            names = [text(n) for n in spec.children_by_field_name("name")]
            source = field(spec, "value")
            if source is None:
                values = [self.zero_value(field(spec, "type")) for _ in names]
            else:
                values = self._unpack(spec.children_by_field_name("name"), source)
                values = [self._typed(field(spec, "type"), v) for v in values]
            for name, val in zip(names, values, strict=True):
                self.declare(name, val)
        return True

    def _typed(self, type_node: Any, val: Val) -> Val:
        if type_node is not None and self.is_client_type(type_node):
            return join(val, Val(kind="client"))
        return val

    def zero_value(self, type_node: Any) -> Val:
        kind = text(type_node)
        if kind == "string":
            return Val(const="")
        if kind == "bool":
            return Val(const=False)
        if kind in {"strings.Builder", "bytes.Buffer"}:
            return fresh(kind="builder")
        if self.is_client_type(type_node):
            return fresh(kind="client")
        plain = type_node.type in _REFERENCE_TYPES
        if plain or kind in self.plain_structs or kind in {"error", "int", "int64", "float64"}:
            return Val(cell=Cell())
        return fresh(Taint.UNKNOWN)

    def _s_const_declaration(self, node: Any) -> bool:
        for spec in named(node):
            names = [text(n) for n in spec.children_by_field_name("name")]
            source = field(spec, "value")
            values = self.values_of(source) if source is not None else []
            for index, name in enumerate(names):
                self.env.declare(name, values[index] if index < len(values) else CLEAN)
        return True
