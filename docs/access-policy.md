# Expected access: who should reach what

Experimental (ADR-024). Switch it on with `FORTKNOXX_EXPERIMENTAL=access_policy`.
With it off, live tests behave as before and every summary says verdicts are
inferred.

## What it is for

The access tests can prove that one user received another user's data. They
cannot know whether that was meant to happen. A declaration states the intent
per route, so that:

- sharing you intend (a forum post every signed-in user may read) stops being
  reported, and is listed under "As declared";
- an access you say should be refused is reported with the rule it breaks;
- a refusal of something you allow is listed as an "Unexpected refusal";
- a rule that no test reached is listed as "Not tested". It is never shown as
  refused or safe.

## Writing one

Repository > Live testing > Expected access.

1. Give each test user a role (and a tenant, if your application has them)
   under "Roles of the test users". The two users compared with each other
   must share both.
2. Add routes and choose who should reach each: only the owner, the owner's
   tenant, any signed-in user, everyone, or named roles. A route without a
   rule stays undecided.
3. "Add routes from the last live test" pre-fills routes where other users
   were really refused as "Only the owner". An access that was seen is only
   suggested; nothing is accepted until you click it.
4. Save the draft. A draft changes nothing.
5. Someone who may approve applies it. If the draft lets more people in than
   before, the approver must be someone who did not edit it.

## Routes without a guard in the code

With the feature on, every route handler the code scan found without a guard
is tried with two users where a test exists, and listed with what the live
test saw. A missing guard is a reason to test, not a finding.

## Limits

- Tenants are not yet tested apart from each other; every result says so.
- GraphQL operations, tenants chosen by header or subdomain, and agent runs
  are not judged.
- A declaration never makes a result stronger. It can only say whether an
  access that was observed was meant to be possible.
