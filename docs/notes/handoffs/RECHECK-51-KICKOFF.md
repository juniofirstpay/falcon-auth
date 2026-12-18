# RECHECK-51-KICKOFF.md: orchestrator kickoff for the #51 build (`require()` recheck policy)

> **For the orchestrator thread**, started by the owner in the main checkout. Launch and monitor only. Never rule a
> fork, edit the brief, push, merge into `main`, or open a PR or issue.

## Inputs

| Item | Where |
|---|---|
| Planning branch | `feat-51-recheck`, checked out in the main checkout: the planning commit (this file and `recheck-51-brief.md`) on `origin/main` `6bc4512` (v0.10.0) |
| Spec | #51 and its design comment (D1–D7): https://github.com/juniofirstpay/falcon-auth/issues/51#issuecomment-7840592735 |
| Brief | `docs/notes/handoffs/recheck-51-brief.md` |
| Test env | `.venv/` in the main checkout (Python 3.12, gitignored). Baseline at `6bc4512`: **751 passed**, mypy **1 error** (the existing one at `eastwest/uvicorn_protocols.py:62`) |

## Steps

0. **Gate.** Stop on any failure here.
   - `git fetch origin`. `git rev-parse origin/main` must start `6bc4512`. If it doesn't, `main` has moved: stop, because the planning thread has to re-ground.
   - `git branch --show-current` is `feat-51-recheck`.
   - `git log -1 --format=%s` is the planning commit, and its parent is `6bc4512`.
   - `git status --porcelain` is empty.
   - `.venv/bin/python -m pytest -q -p no:cacheprovider` → `751 passed`.
   - Record the planning commit as `<plan-tip>`.
1. **Lane B1** (the only lane).
   - `git worktree add .claude/worktrees/recheck-51 -b feat-51-recheck-build <plan-tip>`.
   - Then run `claude --bg --model sonnet --permission-mode auto -n falcon-auth-recheck-51 -w recheck-51 "<B1 prompt>"`.
2. **Monitor, then spot-check the return.**
   - Run the brief's merge-back checks yourself.
   - `git diff --stat <plan-tip>..feat-51-recheck-build` stays inside the brief's scope.
   - `git diff <plan-tip>..feat-51-recheck-build -- src/falcon_auth/trustcontext.py pyproject.toml` is empty.
   - `docs/notes/handoffs/recheck-51-RETURN.md` exists on the branch, and every R1–R9 row has a status.
   - If the return lists a surfaced fork, **don't merge**: go to step 5 and report it.
3. **Merge.** In the main checkout, on `feat-51-recheck`: `git merge --no-ff feat-51-recheck-build`. Record the tip.
4. **Checkpoint**, on the merged tip in the main checkout:
   - `.venv/bin/pip install -q -e '.[dev]'`, then `.venv/bin/python -m pytest -q -p no:cacheprovider` → more than 751 passed, 0 failed.
   - `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_recheck.py tests/test_no_framework_leak.py` → green.
   - `.venv/bin/mypy` → exactly 1 error, the existing one.
5. **Report:**
   - the commit block (`<plan-tip>`, the B1 tip, the merged tip, or "not merged");
   - test and mypy results;
   - forks surfaced, quoted from the return packet;
   - the worktrees left behind.

   Nothing is pushed. Leave `.claude/worktrees/recheck-51` in place for the planning thread's review.

## Prompts

**B1 prompt:**

> You are build session recheck-51 in `.claude/worktrees/recheck-51`, on branch `feat-51-recheck-build`, based on `<plan-tip>`.
>
> Read `docs/notes/handoffs/recheck-51-brief.md` and follow it exactly, starting with its base guard. Issue #51 and its design comment (https://github.com/juniofirstpay/falcon-auth/issues/51#issuecomment-7840592735, D1–D7) are the spec.
>
> Git rules, verbatim:
> - No `git stash` (every worktree shares the stash stack). No branch switching. No push. WIP commits on your own branch only.
> - Stage by explicit path; never `git add -u` or `git add .`. Never stage `.venv/`, `*.egg-info/` or untracked local scripts.
> - Never edit `pyproject.toml`'s version, and never edit the brief or the kickoff.
>
> Use Python 3.12 for your own `.venv` in the worktree, as the brief says.
>
> On any stop condition, stop and write it in the return packet `docs/notes/handoffs/recheck-51-RETURN.md`, then print the packet at the end.
