"""What to change in a refused legitimate request, from what kind of refusal it was."""

from __future__ import annotations

from dataclasses import replace

from engines.api_testing.builder.classify import Outcome
from engines.api_testing.builder.model import PreparedRequest
from engines.api_testing.builder.names import words
from engines.api_testing.builder.recipe import Recipe
from engines.api_testing.safe_get import ACCOUNT_FIELD, HAS_SIDE_EFFECT, is_safe_to_open

_FORCES = frozenset({"force", "forced", "confirm", "confirmed", "cascade"})


def _has_unsent(recipe: Recipe, request: PreparedRequest) -> bool:
    """Whether "every writable field" would add anything to what was just refused."""
    if recipe.every_field or not recipe.bodies:
        return False
    properties = recipe.bodies[recipe.body_index].schema_.get("properties", {})
    return bool(set(properties) - {path.split(".")[0] for path in request.value_sources})


def _would_act(path: str) -> bool:
    """By its name the field forces, confirms or destroys: any text in it is a yes."""
    parts = words(path)
    return bool(
        HAS_SIDE_EFFECT.search(path)
        or ACCOUNT_FIELD.search(path)
        or _FORCES & set(parts)
        or not is_safe_to_open("_".join(parts))
    )


def _may_add(recipe: Recipe, path: str) -> bool:
    """A name the shape did not declare must not turn the request into one that does something."""
    schema = recipe.bodies[recipe.body_index].schema_ if recipe.bodies else {}
    for part in path.split("."):
        schema = schema.get("items", schema)
        if part not in schema.get("properties", {}):
            return not _would_act(path)
        schema = schema["properties"][part]
    return True


def repair(
    retried: set[Outcome], recipe: Recipe, request: PreparedRequest, named: list[str], outcome: Outcome
) -> Recipe | None:
    """The same shape, changed by what this answer says; None when there is nothing left to change."""
    if outcome is Outcome.REJECTED:
        unsent = {n for n in named if n not in request.value_sources}
        new = {n for n in unsent if _may_add(recipe, n)} - recipe.added
        if new:
            return replace(recipe, added=recipe.added | new)
        return replace(recipe, every_field=True) if _has_unsent(recipe, request) else None
    if outcome is Outcome.UNSUPPORTED_TYPE and recipe.body_index + 1 < len(recipe.bodies):
        return replace(recipe, body_index=recipe.body_index + 1)
    if outcome is Outcome.CONFLICT and outcome not in retried:
        retried.add(outcome)
        return recipe  # building again draws fresh unique values
    if outcome is Outcome.SERVER_ERROR and outcome not in retried and (recipe.added or recipe.every_field):
        retried.add(outcome)
        return Recipe(recipe.shape, recipe.body_index)
    return None
