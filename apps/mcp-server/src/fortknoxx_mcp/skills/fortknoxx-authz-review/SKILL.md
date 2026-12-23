---
name: fortknoxx-authz-review
description: Review API code and configuration for broken object-level, function-level and property-level authorization. Use when FortKnoxx reports a BOLA, BFLA, unauthenticated-access or mass-assignment finding (FK-BL*, FK-MA*, CWE-639, CWE-862, CWE-863), when adding a new endpoint that takes a resource or user id, or when reviewing role checks, tenant scoping and request-body binding.
rule_ids:
  - FK-BL001
  - FK-BL002
  - FK-BL003
  - FK-BL004
  - FK-BL005
  - FK-BL006
  - FK-BL007
  - FK-BL008
  - FK-BL009
  - FK-BL010
  - FK-BL011
  - FK-BL015
  - FK-BL016
  - FK-MA001
  - FK-MA002
  - CWE-639
  - CWE-862
  - CWE-863
---

# FortKnoxx authorization review

## Quick workflow

1. List every handler that reads or writes a record addressed by an id (path, query, body or header).
2. For each one, find the line that proves the caller may touch that exact record. No such line means the handler fails.
3. List every handler that performs a privileged action (admin, billing, export, delete) and find its role or permission check.
4. List every handler that binds a request body onto a model and note which fields are copied.
5. Confirm authentication is applied by default and public routes are an explicit allowlist.
6. Re-run the failing FortKnoxx test (see Notes for retest) after the fix.

## Checklist

- [ ] Every object lookup filters by the caller's identity or tenant (owner id or tenant id in the query), not by id alone.
- [ ] The owner or tenant comes from the verified session, never from a request field.
- [ ] Write paths (update, delete, state change) apply the same ownership check as read paths.
- [ ] Identifiers inside credential-like fields (reset tokens, API key ids, invite ids) are bound to the caller too.
- [ ] Privileged actions check a role or permission in the service layer, not only in the UI or a route prefix.
- [ ] Routes are denied by default; any unauthenticated route is listed on purpose.
- [ ] Request bodies are validated against an explicit allowlist of writable fields; role, owner, tenant, price and status fields are not writable by clients.
- [ ] Response objects pass through explicit output models, so no foreign or internal fields appear.
- [ ] Resource ids are unguessable (UUIDv4 or similar); this is defence in depth and never replaces the checks above.
- [ ] Negative tests exist: user A requesting user B's resource gets 403 or 404.

## Defender view

Vulnerable (Python/FastAPI): the id alone selects the row.

```python
@router.get("/invoices/{invoice_id}")
async def get_invoice(invoice_id: str, user=Depends(current_user)):
    return await db.invoices.find_one({"id": invoice_id})
```

Safe: the query is scoped to the verified caller.

```python
@router.get("/invoices/{invoice_id}")
async def get_invoice(invoice_id: str, user=Depends(current_user)):
    doc = await db.invoices.find_one({"id": invoice_id, "owner_id": user.id})
    if doc is None:
        raise HTTPException(404)  # same answer for missing and foreign
    return InvoiceOut.model_validate(doc)
```

Vulnerable (Node/Express): the whole body is copied onto the record.

```js
app.patch("/users/:id", auth, async (req, res) => {
  await User.updateOne({ _id: req.params.id }, req.body);
  res.sendStatus(204);
});
```

Safe: scoped filter plus allowlisted fields.

```js
const Patch = z.object({ displayName: z.string().max(80) }).strict();
app.patch("/users/me", auth, async (req, res) => {
  const body = Patch.parse(req.body);
  await User.updateOne({ _id: req.user.id }, body);
  res.sendStatus(204);
});
```

## Remediation

Centralise the ownership rule so handlers cannot forget it.

```python
async def get_owned(model, obj_id: str, user) -> dict:
    doc = await model.find_one({"id": obj_id, "tenant_id": user.tenant_id, "owner_id": user.id})
    if doc is None:
        raise HTTPException(404)
    return doc
```

For function-level checks, declare the permission on the route and deny when it is absent.

```python
def require(permission: str):
    def dep(user=Depends(current_user)):
        if permission not in user.permissions:
            raise HTTPException(403)
        return user
    return dep

@router.delete("/admin/users/{uid}", dependencies=[Depends(require("users:delete"))])
async def delete_user(uid: str): ...
```

For mass assignment, replace "bind everything" with a strict input model (`extra="forbid"` in pydantic, `.strict()` in zod) that contains only client-writable fields. In multi-tenant databases, prefer row-level security so a missing `WHERE` cannot leak rows.

## Notes for retest

- FK-BL001 to FK-BL011: repeat the finding's recorded request using the second identity's token against the first identity's resource id. Expected safe response: 403 or 404 with no resource content, and for write variants a follow-up read as the owner shows the record unchanged.
- Unauthenticated variants: repeat the request with no credentials. Expected: 401 (or 403) and an empty body.
- BFLA: repeat the privileged request with a low-privilege token. Expected: 403, and no server-side effect.
- FK-MA001 and FK-MA002: resend the recorded body including the extra privileged field. Expected: the field is rejected (422) or ignored, and a read-back shows the stored value is unchanged.
- Record the exact request and the expected status with the finding so the retest is repeatable.
