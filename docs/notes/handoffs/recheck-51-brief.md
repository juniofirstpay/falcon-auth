# TASK-BRIEF: recheck-51 · `require()` re-reads fresh once before refusing on a cached copy

> From the planning thread to the build session; the orchestrator launches you.
>
> - Write only within your allocation.
> - **Surface forks, don't decide them.**
> - Write your return packet to `docs/notes/handoffs/recheck-51-RETURN.md`. Fill it in as you go and print it at the end, because you cannot message the planning thread.

- **Task ID:** recheck-51. **Phase:** build (branch). **Issue:** `Closes #51`.
- **Where you work:** the worktree `.claude/worktrees/recheck-51`, on branch `feat-51-recheck-build`.
  - Your base is `feat-51-recheck`: the planning commit (this brief and `RECHECK-51-KICKOFF.md`) on top of `origin/main` `6bc4512` (v0.10.0).
  - The orchestrator merges your branch back into `feat-51-recheck`.
- **Objective:** `require(..., recheck=...)` re-reads the trust context once, fresh, before refusing a request on a routine cached copy, for the denials the route opts into. Off by default. With `recheck=NONE`, every response is byte-identical to v0.10.0.
- **Spec:** issue #51 as amended by the design comment
  (https://github.com/juniofirstpay/falcon-auth/issues/51#issuecomment-7840592735, decisions D1–D7). This brief is the buildable form of that spec. **Where the two disagree, stop.**

## Scope

**In:**

| File | Change |
|---|---|
| `src/falcon_auth/entitlement/recheck.py` | **new**: R1 |
| `src/falcon_auth/entitlement/__init__.py`, `src/falcon_auth/__init__.py` | export `Recheck` |
| `src/falcon_auth/principal.py` | R2 |
| `src/falcon_auth/entitlement/resolver.py` | R3 only |
| `src/falcon_auth/errors.py` | R4: `SubjectNotReachable.cause` only |
| `src/falcon_auth/entitlement/grants.py` | R4: set `cause` at `:162`, `:170` and `:194`, nothing else |
| `src/falcon_auth/adapters/hooks.py` | R5–R8: `require()`, a private decision helper, the log line |
| `tests/test_recheck.py` | **new**: T1–T22 |
| `tests/test_routine_trust_cache.py` (`:268–300`), `tests/test_c078_token_floor.py` (`:400–420`) | **only** where R3's new `_context()` return shape forces a change |
| `require()` docstring · `docs/ENTITLEMENT.md` · `README.md` | R9 |

**Out:**
- `trustcontext.py` as a whole, including `TrustContextCache`, `TrustContextClient` and the docstring at `:33–34`. That docstring belongs to #52.
- `enforcer.py` · `flatness.py` · `assurance/` · `eastwest/` · `identity/` · `adapters/middleware.py` · `adapters/routing.py` · `adapters/errors.py`.
- The `Resolver` protocol's signature, and `GrantAllResolver`, which never sets the new fields by design.
- The `pyproject.toml` version and any release step; the owner makes the release commit.
- The C-079 §6 line (Q4) and ETag revalidation (#52).
- The existing mypy error at `eastwest/uvicorn_protocols.py:62`.

## Inputs to read

- Issue #51 and its design comment, in full.
- `src/falcon_auth/adapters/hooks.py:376–500`: `require()` today.
- `src/falcon_auth/entitlement/resolver.py:119–316`: `Resolver`, `resolve()`, `_principal()`, `_context()`.
- `src/falcon_auth/entitlement/grants.py:136–195` (`select`) · `src/falcon_auth/errors.py:95–213` · `src/falcon_auth/principal.py`.
- `src/falcon_auth/trustcontext.py:532–629`: what the copy's age means (`0.0`, real age, `math.inf`).
- Test fixtures to copy from:
  - `tests/test_routine_trust_cache.py`: `_Mem`, `_Auth`, `_User`, `_Clock`, `_setup`, `_request`, and the `_Old` resolver at `:251`.
  - `tests/test_actor_types_subject_ref.py`: Subject-Ref, delegation and shadow fixtures.
  - `tests/test_c078_token_floor.py:395–420`.
  - Log capture uses `structlog.testing.capture_logs`, as `tests/test_route_lint.py` does.
- `docs/ENTITLEMENT.md:87–144` (the Phase 2 tree) and `:269–293` ("Freshness follows the consequence class").

## Rulings

These come from the design comment. D1–D6 are restated as R1–R9 below.

| # | Ruling |
|---|---|
| D1 | The re-read is `resolve(user, consequential=False, fresh=True)`. When `recheck` isn't empty, refuse at import time a resolver whose `resolve` accepts neither `fresh` nor `**kwargs`. **Auth can't answer** (`AuthzUnavailable` and its subclasses, a last-good copy served, or `AuthzMisconfigured`) → the request gets the **original denial**. **Auth answers about the user** (`SessionMiss`, `TokenSuperseded`, `Unauthenticated`, or `AuthzUnavailable` from a grant missing in the register) → **that answer stands**. |
| D2 | `Principal.context_source` (`"fresh"`, `"copy"` or `"last_good"`) plus `context_age_s`. **Re-check only when `context_source == "copy"`.** |
| D3 | One INFO line per re-check, with `outcome` one of `overturned`, `confirmed`, `changed` or `no_answer`, and the fields in R8. No user or session data. |
| D4 | Set per route. **The `recheck=` value is not validated** (decided: not adopted). |
| D5 | `CAPABILITY_DENIED` can be selected but isn't in `PROMOTIONS`. Denials are matched by **exact class**. |
| D6 | Default `NONE`. |

### Invariants at risk

| Invariant | Holds because |
|---|---|
| No change by default | With `recheck=NONE` there is no second resolve and no new log line. The existing suite passes **unchanged**, apart from the R3 call-site edits. |
| Bounded calls | At most one extra resolve per request, only after a denial, only when the principal's `context_source` is `"copy"`. |
| Never worse than off when auth can't answer | Auth can't answer → original denial. The re-check never causes a 5xx. |
| One answer for every subject refusal (H2, H4, RUL-177) | `cause` never reaches the response. All three causes render the same `404 PLAT0008` body. |
| The fresh answer stands | After a re-read, the request's outcome is whatever the fresh principal produces. |
| No personal data in logs | The re-check line carries no user ref, session ref or `Subject-Ref` value. |
| Framework-free core | `entitlement/recheck.py` imports nothing from Falcon, and `tests/test_no_framework_leak.py` passes. |

## What to build

| § | Behaviour |
|---|---|
| R1 · `entitlement/recheck.py` | `class Recheck(enum.Enum)` with members `ONBOARDING_INCOMPLETE = "onboarding_incomplete"` (RUL-187), `NO_LIVE_DELEGATION = "no_live_delegation"` (C-053 H4) and `CAPABILITY_DENIED = "capability_denied"`. Module constants `NONE: frozenset[Recheck] = frozenset()` and `PROMOTIONS = frozenset({ONBOARDING_INCOMPLETE, NO_LIVE_DELEGATION})`. Docstring: a closed set, because the library decides which denials qualify. `Recheck` is exported from `falcon_auth.entitlement` and the root `falcon_auth`. `NONE` and `PROMOTIONS` stay importable from `falcon_auth.entitlement.recheck`. |
| R2 · `Principal` | Append after `opened_by_delegation`: `context_source: ContextSource = field(default="fresh", compare=False)` and `context_age_s: float = field(default=0.0, compare=False)`, where `ContextSource = Literal["fresh", "copy", "last_good"]`. Doc comments: `AuthServiceResolver` sets both; a principal built any other way reads as `"fresh"` and is never re-checked. |
| R3 · resolver | `_context()` also reports where its answer came from: a fetch gives `"fresh"` (age `0.0`), the routine copy gives `"copy"` (its age), and the last-good copy gives `"last_good"` (its age, which may be `inf`). `resolve()` passes both values to `_principal()`. The principal from the superseded-token re-read (`:212`) is `"fresh"`. **Nothing else changes.** |
| R4 · `SubjectNotReachable.cause` | A keyword-only `cause: str \| None = None`, stored as `self.cause`. **Not** in `extras`, and **not** in `wire_extras()`. `grants.py` sets `"operator_only"` at `:162`, `"shadow"` at `:170` and `"no_live_delegation"` at `:194`. |
| R5 · `require()` signature | Add the keyword `recheck: Collection[Recheck] = NONE`, stored as `frozenset(recheck)`. **When it isn't empty**, at decoration time: if `resolver.resolve` accepts neither a `fresh` parameter nor `**kwargs`, or its signature can't be read, raise `ValueError` naming `recheck=`, `fresh=` and the `Resolver` protocol. With `recheck=NONE` there is no check, so v0.10.0's promise to old resolvers still holds. |
| R6 · decision helper | Move grant selection and the capability decision into a private helper that does no I/O. It raises exactly what today's code raises and returns the principal with `subject_ref`, `opened_by` and `opened_by_delegation` set. The hook keeps today's handling of the rest: `Vary: Subject-Ref` is appended **once**, before the first decision; `ActorTypeNotAdmitted` gives the `actor_type_mismatch` warning plus `HTTPRouteNotFound`. `req.context.principal` is set exactly where today's code sets it, after selection succeeds, and a later decision overwrites it. **On every refusal, the principal left there has `opened_by is None`.** |
| R7 · the re-check | (a) Resolve as today, then decide. (b) If the decision raises `OnboardingIncomplete`, `SubjectNotReachable` or `CapabilityDenied`, check eligibility. All three must hold: the principal's `context_source == "copy"`; the denial's **exact** class maps to a member in `recheck` (`SessionMiss` never qualifies); and for `SubjectNotReachable`, `cause == "no_live_delegation"`. Not eligible → raise as today. (c) Eligible → re-read with `resolver.resolve(user, consequential=False, fresh=True)`. If that raises `AuthzUnavailable` (or a subclass) or `AuthzMisconfigured`, log `no_answer` and raise the **original** denial. If it raises any other `AuthzError`, log `changed` and let it propagate. If the fresh principal's `context_source == "last_good"`, log `no_answer` with `result="last_good"` and raise the original denial. (d) Otherwise decide again on the fresh principal. Same exact class as the original → `confirmed`, raise it. A different refusal, including `AuthzUnavailable` from the register check or `ActorTypeNotAdmitted` → 404 as today, → `changed`, raise it. Passes → `overturned`. **Only one re-check per request.** Routes with `consequential=True` or `fresh=True` never produce `"copy"`, so they're excluded without any extra code. |
| R8 · the log line | Use `structlog.get_logger("authz")`, the resolver's logger name, so the line reads `authz: recheck`. Event `"recheck"`, level **INFO**, one line per re-check. Fields: `outcome`, `denial` (the original's class name), `result` (only for `changed` and `no_answer`: the fresh refusal's class name, or `"last_good"`), `capability`, `uri_template` (`getattr(req, "uri_template", None)`), `copy_age_s` (the first principal's `context_age_s` rounded to 0.1). **No other fields.** |
| R9 · docs | **`require()` docstring:** a paragraph on `recheck=`. **`docs/ENTITLEMENT.md`:** add the re-check branch to the Phase 2 tree, and a short subsection after "Freshness follows the consequence class" covering the "grant added" direction, `PROMOTIONS`, the four outcomes and the no-answer rule. **`docs/FLOW.md`:** change it only if it describes `require()`'s refusals (check; today it doesn't seem to). **`README.md`:** one clause in the `entitlement/` row of the Landed table. |

## Tests (`tests/test_recheck.py`)

Copy the fixtures you need; don't import from other test modules. "Fetches" means calls to the fake auth's `fetch` **during the request**, after the copy has been warmed.

| # | Case | Expect |
|---|---|---|
| T1 | Copy holds only `ONBOARDING_GRANT`; auth now returns `CUSTOMER_GRANT`; `recheck=PROMOTIONS` | Passes, `opened_by == "CUSTOMER_GRANT"`, 1 fetch. The copy now holds `CUSTOMER_GRANT`: the next routine request passes with 0 fetches. Log `overturned`. **Fails on `6bc4512`.** |
| T2 | Same as T1, `recheck` left at its default | `OnboardingIncomplete`, 0 fetches, no re-check line |
| T3 | Copy and fresh read both hold only `ONBOARDING_GRANT` | `OnboardingIncomplete`, 1 fetch, log `confirmed` |
| T4 | The first principal isn't from the copy: (a) cold cache, (b) a `fresh=True` route, (c) a `consequential=True` route | The denial, exactly 1 fetch, no re-check line |
| T5 | A stub resolver: the first call returns a `"copy"` principal holding only `ONBOARDING_GRANT`; the second raises `AuthzUnavailable` / `UpstreamTimeout` / `UpstreamBadResponse` / `AuthzMisconfigured` (parametrised) | The **original** `OnboardingIncomplete`. Log `no_answer` with `result` set to the class name. |
| T5b | Real `AuthServiceResolver`: the copy denies, and auth's fetch raises `AuthzMisconfigured` | The original `OnboardingIncomplete`, `no_answer` |
| T6 | Real `AuthServiceResolver`: the copy denies, and auth's fetch raises `AuthzUnavailable`, so the last-good copy is served | The original denial. Log `no_answer` with `result="last_good"`. |
| T7 | `SubjectNotReachable` with cause `operator_only` (`:162`) and with cause `shadow` (`:170`), with every `Recheck` member selected | 404, 0 fetches, never re-checked |
| T8 | Actor type not admitted, with every member selected | `HTTPRouteNotFound`, never re-checked |
| T9 | Request carries `Subject-Ref`; H4 from the copy, then re-checked | `Vary: Subject-Ref` appended **exactly once** |
| T10 | A host resolver that never sets `context_source` | Never re-checked |
| T11 | Copy lacks the grant the route needs; the fresh read has it. (a) `recheck={CAPABILITY_DENIED}`, (b) `recheck=PROMOTIONS` | (a) Passes. (b) `CapabilityDenied`, 0 fetches. |
| T12 | H4: the copy has no live delegation for the subject; the fresh read has one; `PROMOTIONS` | Passes. `subject_ref` and `opened_by_delegation` come from the fresh read. |
| T13 | Import-time check: a `resolve` without `fresh` or `**kwargs` (the `_Old` shape), with (a) `recheck=PROMOTIONS`, (b) `recheck=NONE`; (c) a `resolve` with `**kwargs` and `PROMOTIONS` | (a) `ValueError` when `require(...)` is called. (b) Accepted, and the request works. (c) Accepted. |
| T14 | A wrapper resolver that forwards `**kwargs` to `AuthServiceResolver` and returns its principal | Re-checked and overturned without error |
| T15 | First read served last-good: auth is down and the copy is older than its time limit | The denial, no re-check, exactly 1 fetch attempt |
| T16 | Re-read: auth answers 404 or 410 | `SessionMiss`, the copy is forgotten, log `changed` with `result="SessionMiss"` |
| T17 | Re-read: the fresh `current_jti` differs from the token's `jti` | `TokenSuperseded`, log `changed` |
| T18 | Re-read: the fresh feed carries a grant the register doesn't list | `AuthzUnavailable`, log `changed` |
| T19 | Every log line from T1, T3, T5, T6, T16 | Field set is exactly `{outcome, denial, capability, uri_template, copy_age_s}`, plus `result` only for `changed` and `no_answer`. No field value equals the user ref, session ref or `Subject-Ref`. |
| T20 | `SubjectNotReachable` with each of the three causes, rendered via `render_falcon_auth_error` | Byte-identical status and body. `cause` is absent from `wire_extras()` and `extras`. |
| T21 | The resolver sets `context_source` and `context_age_s` for a fetch, the routine copy and the last-good copy; two principals differing only in these fields compare equal | As stated |
| T22 | `req.context.principal` after T1 (overturned), T3 (confirmed) and T11b (refused) | T1: the fresh principal, with `opened_by` set. T3 and T11b: `opened_by is None`. |

- **Fail → pass:** show that T1 fails on `6bc4512` and passes on your branch. Check it in a temporary worktree at `6bc4512` with only `tests/test_recheck.py` copied in, never with `git stash`. Record both results.
- **Environment:** in your worktree, run `~/.pyenv/versions/3.12.12/bin/python3.12 -m venv .venv && .venv/bin/pip install -q -e '.[dev]' mypy`. `.venv/` is gitignored. Use Python 3.12, as the Pipfile does: on 3.13, `tests/test_eastwest_mtls.py` fails for reasons unrelated to this work (stricter X.509 checks).
- **Run:** `.venv/bin/python -m pytest -q -p no:cacheprovider`. The whole suite takes about 5 s. The baseline at `6bc4512` is **751 passed**. Then run `.venv/bin/mypy`, which must report **exactly 1 error**, the existing one at `eastwest/uvicorn_protocols.py:62`.

## First step: base guard

Before any edit, check all three:
- `git merge-base HEAD origin/main` is `6bc4512`.
- HEAD contains `docs/notes/handoffs/recheck-51-brief.md` and `docs/notes/handoffs/RECHECK-51-KICKOFF.md`.
- `grep -c 'recheck' src/falcon_auth/adapters/hooks.py` prints `0`.

If any check fails, **stop**.

## Git rules

The orchestrator passes these word for word to any child.

- No `git stash` (every worktree shares the stash stack). No branch switching. No push. WIP commits on your own branch only.
- Stage by explicit path; never `git add -u` or `git add .`. Never stage `.venv/`, `*.egg-info/` or untracked local scripts.
- Never edit `pyproject.toml`'s version, and never edit this brief or the kickoff.

## Stop conditions

Stop, write the reason in the return packet, and never decide or work around it, if you hit:
- a fork R1–R9 doesn't settle;
- a test failing against real code;
- any `recheck=NONE` response that differs from v0.10.0;
- an existing test needing an edit beyond R3's call sites;
- scope that has to grow past the files above;
- a disagreement between this brief and the #51 design comment.

## What the planning thread checks on merge-back

- [ ] R1–R9 built as written. Any deviation is listed in the return packet as a surfaced fork.
- [ ] `recheck=NONE`: no second resolve, no new line; the existing suite is green with only R3's call-site edits.
- [ ] Eligibility matches exact class and requires `context_source == "copy"`. `SessionMiss` never qualifies, and neither do the `operator_only` or `shadow` causes.
- [ ] The re-read is `consequential=False, fresh=True`. The import-time check runs only when `recheck` isn't empty.
- [ ] "Auth can't answer" gives the original denial; "auth answers about the user" stands. Each outcome logs exactly the R8 fields.
- [ ] `cause` never reaches the response (T20). `Vary` is appended once (T9). `opened_by is None` on every refusal (T22).
- [ ] `trustcontext.py`, the `Resolver` protocol, `GrantAllResolver` and the `pyproject.toml` version are untouched.
- [ ] Fail → pass shown for T1. Full suite green on 3.12, mypy shows only the existing error.
- [ ] Scope reported honestly: anything not built is marked PARKED, and skipped work is named.

**Constraints:** build in the current idiom: docstrings that cite the rule (C-xxx / RUL-xxx) they implement, imports at module top, `mypy --strict` clean for new code. Keep it terse and prefer tables over prose.

## Return packet (`docs/notes/handoffs/recheck-51-RETURN.md`)

1. Commit block: base, your tip.
2. R1–R9 status: built, PARKED or forked.
3. Forks surfaced, each with the options and the evidence.
4. Test results: the suite count, mypy, and fail → pass for T1.
5. `git diff --stat` against your base.
6. Anything not done.

Commit it on your branch as the last commit.

## Not in this build

These belong to the planning thread:
- the independent review (this is security-bearing: the authorization gate);
- the PR;
- the release commit (`pyproject.toml` → 0.11.0);
- Q4 (the C-079 §6 line) and #52 (ETag revalidation).
