"""YAML loaders for text this product did not write.

A merge key (``<<``) is expanded while loading, so nested ones grow exponentially
before any size check on the result can run.
"""

from __future__ import annotations

from typing import Any

import yaml
from yaml.constructor import ConstructorError

_MAX_MERGED = 10_000  # keys pulled in by merges, over one document
_MERGE = "tag:yaml.org,2002:merge"


class _BoundedMerge:
    merged = 0

    def flatten_mapping(self, node: Any) -> None:
        for key, value in node.value:
            if key.tag != _MERGE:
                continue
            sources = value.value if isinstance(value, yaml.SequenceNode) else [value]
            for source in sources:
                if isinstance(source, yaml.MappingNode):
                    self.flatten_mapping(source)
                    self.merged += len(source.value)
                    if self.merged > _MAX_MERGED:
                        raise ConstructorError(None, None, "too many merged keys", node.start_mark)
        super().flatten_mapping(node)  # type: ignore[misc]


class BoundedSafeLoader(_BoundedMerge, yaml.SafeLoader):
    """Pure Python: deeply nested text raises instead of killing the process."""


class BoundedCSafeLoader(_BoundedMerge, getattr(yaml, "CSafeLoader", yaml.SafeLoader)):  # type: ignore[misc]
    """The C parser, for documents from the repository."""
