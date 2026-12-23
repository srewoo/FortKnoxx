"""Which known objects an id-bearing route may be about, when it is not the plain ``/things/{id}``.

Many APIs list objects in one place and address them in another: the list is
``/vehicle/vehicles`` or ``/orders/all``, the object ``/vehicle/{id}/location``
or ``/orders/{id}``. The objects a user was seen to own under the same path are
tried in such a route, with each identifier they carry (``id``, ``uuid``).
The proof decides: a wrong guess fails its baseline and is dropped.
"""

from __future__ import annotations

from engines.api_testing.context import ContextEngine, Resource

MAX_OBJECTS, MAX_IDS = 3, 2


def nearby(engine: ContextEngine, template: str) -> list[tuple[Resource, str]]:
    """``(object, path)`` candidates for a route with one parameter."""
    head, _, tail = template.partition("{")
    rest = tail.partition("}")[2]
    if "{" in rest or head.count("/") < 2:  # one parameter, and more than a bare "/{id}"
        return []
    near = [
        r
        for r in engine.resources.values()
        if r.collection.startswith(head) or r.collection == head.rstrip("/")
    ]
    private_first = sorted(near, key=lambda r: (r.private is not True, r.owner, r.rid))
    picked: dict[str, list[Resource]] = {}
    for res in private_first:  # a few per owner, so both users' objects get tried
        picked.setdefault(res.owner, [])
        if len(picked[res.owner]) < MAX_OBJECTS:
            picked[res.owner].append(res)
    return [
        (res, f"{head}{value}{rest}")
        for owned in picked.values()
        for res in owned
        for value in (res.ids or (res.rid,))[:MAX_IDS]
    ]
