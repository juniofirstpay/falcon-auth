# RETURN: recheck-51

## 1. Commits

- Base: `0789b07` (on `origin/main` `6bc4512`, v0.10.0). Base guard passed.
- Code tip: `a6b7776`. This packet is the commit after it.

## 2. R1–R9

| § | Status |
|---|---|
| R1 `recheck.py`, exports | built. `Recheck` is exported from `falcon_auth.entitlement` and `falcon_auth`; `NONE` and `PROMOTIONS` stay in `entitlement.recheck` |
| R2 `Principal` | built. Both fields use `compare=False`, and `ContextSource` is exported from `principal.py` |
| R3 resolver | built. `_context()` returns `(context, age, source)`; the superseded-token re-read gives `"fresh"` |
| R4 `cause` | built. `grants.py` sets all three causes. `cause` is not in `extras` or `wire_extras()` |
| R5 signature, import check | built. The check runs only when `recheck` isn't empty. Without `fresh` or `**kwargs`, or with an unreadable signature, it raises `ValueError` |
| R6 decision helper | built, with one shape deviation (fork F1) |
| R7 re-check | built as written |
| R8 log line | built. Logger `authz`, event `recheck`, INFO, exactly the R8 fields |
| R9 docs | built: `require()` docstring, the `ENTITLEMENT.md` tree and subsection, one clause in the README row. `FLOW.md` doesn't describe `require()` refusals, so it is unchanged |

## 3. Forks surfaced

| # | Item | Options | What I did |
|---|---|---|---|
| F1 | R6 says the helper "raises exactly what today's code raises". A capability refusal has to leave `req.context.principal` set, with `opened_by None`. If the helper raised it, the principal would be lost | (a) the helper **returns** `(decided_principal, refusal \| None)` for `OnboardingIncomplete` and `CapabilityDenied`, and the hook raises it; (b) the helper writes to `req` | (a). Selection errors (`ActorTypeNotAdmitted`, `SubjectNotReachable`, `AuthzUnavailable`) are still raised. The helper is a closure inside `require()`, so it needs no extra arguments for the register or the enforcer. Behaviour is identical |
| F2 | R7(d) lets the second decision raise `SubjectNotReachable`, which is a selection error. Same exact class as the original → `confirmed` | n/a | A second-decision `SubjectNotReachable` is treated as a refusal and compared by class (T12b covers it). Every other `AuthzError` there logs `changed` |

## 4. Tests

- Suite: **787 passed** (751 baseline + 36 in `tests/test_recheck.py`). Python 3.12.
- mypy: **exactly 1 error**, the existing one at `eastwest/uvicorn_protocols.py:62`.
- Existing tests edited: only the `_context()` call sites forced by R3, which now unpack 3 values. That is 1 line in `test_c078_token_floor.py` and 5 in `test_routine_trust_cache.py`.
- **T1 fail → pass.** I copied only `tests/test_recheck.py` into a temporary worktree at `6bc4512` (now removed).
  - Result at `6bc4512`: the file fails at collection with `ImportError: cannot import name 'Recheck'`. That's a weak failure: `Recheck` doesn't exist there.
  - Result on this branch: T1 passes.
  - T2 is the behavioural contrast. It is the T1 scenario with `recheck` at its default, and the refusal stands with 0 fetches. A passing T1 is only meaningful because of that.
- `tests/test_no_framework_leak.py` passes inside the suite.
- Naming: T1–T22 are in the test names (`test_t1_…`). T19's extra check is `test_t19b`, T12's is `test_t12b`.

## 5. `git diff --stat 0789b07`

13 files changed, 938 insertions(+), 65 deletions(-):

- `README.md`
- `docs/ENTITLEMENT.md`
- `src/falcon_auth/__init__.py`
- `src/falcon_auth/adapters/hooks.py` (+214)
- `src/falcon_auth/entitlement/__init__.py`
- `src/falcon_auth/entitlement/grants.py`
- `src/falcon_auth/entitlement/recheck.py` (new)
- `src/falcon_auth/entitlement/resolver.py`
- `src/falcon_auth/errors.py`
- `src/falcon_auth/principal.py`
- `tests/test_c078_token_floor.py`
- `tests/test_recheck.py` (new, 617 lines)
- `tests/test_routine_trust_cache.py`

Untouched: `trustcontext.py`, the `Resolver` protocol, `GrantAllResolver`, and the `pyproject.toml` version.

## 6. Not done

- Nothing PARKED.
- No release step, PR, review, Q4 or #52 (out of scope, per the brief).
- Tests that need `req.get_header` use a small `SimpleNamespace` request, not a real Falcon app. No test goes through Falcon's own error rendering, except T20, which calls `render_falcon_auth_error`.
