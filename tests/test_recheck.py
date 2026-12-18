"""falcon-auth#51: `require(..., recheck=)` re-reads the trust context once, fresh, before it
refuses a request on the routine cached copy.

    refusal decided on the routine copy, route opted in    one fresh read; the fresh answer stands
        fresh read passes                                  overturned
        same refusal                                       confirmed
        a different refusal / an answer about the user     changed
        auth cannot answer (down, misconfigured, last-good) no_answer -> the ORIGINAL refusal
    anything else (cold cache, fresh=True, consequential,
        operator_only / shadow causes, actor type)         never re-checked
    recheck=NONE (default)                                 v0.10.0, no second resolve, no line

Real `AuthServiceResolver` over a dict cache and a counting fake auth wherever the cache matters;
a stub resolver where the test needs to dictate the principal's `context_source`.
"""
from __future__ import annotations

import math
from dataclasses import replace
from types import SimpleNamespace

import falcon
import pytest
from structlog.testing import capture_logs

from falcon_auth.adapters.errors import render_falcon_auth_error
from falcon_auth.adapters.hooks import require
from falcon_auth.adapters.middleware import ACTOR_TYPES_ATTR
from falcon_auth.entitlement import Recheck, build_enforcer
from falcon_auth.entitlement.grants import GrantRow
from falcon_auth.entitlement.recheck import NONE, PROMOTIONS
from falcon_auth.entitlement.resolver import AuthServiceResolver
from falcon_auth.errors import (
    AuthzMisconfigured,
    AuthzUnavailable,
    CapabilityDenied,
    OnboardingIncomplete,
    SessionMiss,
    SubjectNotReachable,
    TokenSuperseded,
    UpstreamBadResponse,
    UpstreamTimeout,
)
from falcon_auth.principal import Principal
from falcon_auth.trustcontext import (
    SESSION_STATE_ENABLED,
    Delegation,
    TrustContext,
    TrustContextCache,
)

ONB, CUST, DELEG, PREM = "ONBOARDING_GRANT", "CUSTOMER_GRANT", "DELEGATED_CUSTOMER_GRANT", "PREMIUM_GRANT"
CTX = {
    "session_ref": "sess-1",
    "user_ref": "user-1",
    "session_trust_level": 1,
    "device_trust_level": 3,
    "client_ref": "client-1",
    "device_ref": "device-1",
    "trust_elevated_until": None,
    "actor_type": "CUSTOMER",
    "session_kind": "NORMAL",
    "delegations": [],
    "grants": [CUST],
}
T0 = 1_000_000.0
FUTURE = "2099-01-01T00:00:00.000Z"
REGISTRY = {"orders:read": "ORDER_READ", "orders:write": "ORDER_WRITE"}
EXPANSION = {
    CUST: ["ORDER_READ"], DELEG: ["ORDER_READ"], PREM: ["ORDER_READ", "ORDER_WRITE"],
}
GRANTS = {
    CUST: GrantRow("CUSTOMER", "self"),
    ONB: GrantRow("CUSTOMER", "self"),
    PREM: GrantRow("CUSTOMER", "self"),
    DELEG: GrantRow("CUSTOMER", "subject"),
    "AGENT_GRANT": GrantRow("OPERATOR", "unbound", "AGENT"),
    "CUSTOMER_IMPERSONATION_GRANT": GrantRow("OPERATOR", "subject", "AGENT"),
}
SECRETS = ("user-1", "sess-1", "u-2")


class _Mem:
    def __init__(self):
        self.store: dict[str, str] = {}

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, ttl):
        self.store[key] = value


class _Auth:
    """Counts fetches; answers `grants` / `delegations`, or raises `next` if it is an exception."""

    def __init__(self):
        self.calls = 0
        self.next: object = SESSION_STATE_ENABLED
        self.grants = [CUST]
        self.delegations: list[dict] = []
        self.current_jti: str | None = None

    async def fetch(self, session_ref, *, user_ref):
        self.calls += 1
        if isinstance(self.next, Exception):
            raise self.next
        extra = {"current_jti": self.current_jti} if self.current_jti is not None else {}
        return TrustContext.model_validate({
            **CTX, **extra, "session_state": self.next, "grants": list(self.grants),
            "delegations": list(self.delegations),
        })


class _User:
    id = "user-1"

    def __init__(self, jti=None):
        self.jti = jti

    def get(self, key):
        return {"sid": "sess-1", "jti": self.jti}.get(key)


class _Clock:
    def __init__(self):
        self.now = T0

    def __call__(self):
        return self.now


class _Req(SimpleNamespace):
    def get_header(self, name):
        return self.headers.get(name)


def _request(*, actors=("CUSTOMER",), subject=None):
    ctx = SimpleNamespace(user=_User())
    setattr(ctx, ACTOR_TYPES_ATTR, set(actors))
    req = _Req(context=ctx, uri_template="/v1/orders",
               headers={"Subject-Ref": subject} if subject else {})
    varies: list = []
    resp = SimpleNamespace(append_header=lambda *a: varies.append(a))
    return req, resp, varies


def _world(routine_ttl=60.0):
    auth, mem, clock = _Auth(), _Mem(), _Clock()
    cache = TrustContextCache(mem, routine_ttl=routine_ttl, clock=clock)
    return auth, mem, clock, cache, AuthServiceResolver(auth, cache)


def _enforcer():
    return build_enforcer(REGISTRY, expansion=EXPANSION, grants=GRANTS)


async def _warm(auth, resolver, clock, *, grants, delegations=()):
    """Warm the copy with `grants`, step 1 s, then leave auth holding what `auth.grants` is."""
    auth.grants, auth.delegations = list(grants), list(delegations)
    await resolver.resolve(_User())
    auth.calls = 0
    clock.now += 1


def _dlg(subject="u-2", grant=DELEG, ref="dlg_1"):
    return {"ref": ref, "grant": grant, "subject_ref": subject, "valid_until": FUTURE}


def _rechecks(logs):
    return [e for e in logs if e["event"] == "recheck"]


async def _run(hook, req, resp):
    with capture_logs() as logs:
        try:
            await hook(req, resp, None, {})
            error = None
        except Exception as e:  # noqa: BLE001
            error = e
    return error, _rechecks(logs)


# ── T1-T3: the point ──────────────────────────────────────────────────────────


async def test_t1_a_grant_added_since_the_copy_overturns_the_refusal():
    auth, _, clock, _, resolver = _world()
    hook = require(_enforcer(), resolver, "orders:read", recheck=PROMOTIONS)
    await _warm(auth, resolver, clock, grants=[ONB])
    auth.grants = [CUST]
    req, resp, _ = _request()
    error, lines = await _run(hook, req, resp)
    assert error is None
    assert req.context.principal.opened_by == CUST
    assert auth.calls == 1
    assert [e["outcome"] for e in lines] == ["overturned"]
    # the fresh read rewrote the copy: the next routine request needs no call
    auth.calls = 0
    req, resp, _ = _request()
    assert await _run(hook, req, resp) == (None, [])
    assert auth.calls == 0


async def test_t2_the_default_is_v0_10_0_exactly():
    auth, _, clock, _, resolver = _world()
    hook = require(_enforcer(), resolver, "orders:read")
    await _warm(auth, resolver, clock, grants=[ONB])
    auth.grants = [CUST]
    req, resp, _ = _request()
    error, lines = await _run(hook, req, resp)
    assert type(error) is OnboardingIncomplete
    assert auth.calls == 0 and lines == []


async def test_t3_a_fresh_read_that_agrees_confirms_the_refusal():
    auth, _, clock, _, resolver = _world()
    hook = require(_enforcer(), resolver, "orders:read", recheck=PROMOTIONS)
    await _warm(auth, resolver, clock, grants=[ONB])
    req, resp, _ = _request()
    error, lines = await _run(hook, req, resp)
    assert type(error) is OnboardingIncomplete
    assert auth.calls == 1
    assert [e["outcome"] for e in lines] == ["confirmed"]
    assert req.context.principal.opened_by is None          # T22


# ── T4: only a refusal decided on the routine copy ────────────────────────────


@pytest.mark.parametrize("route", ["cold", "fresh", "consequential"])
async def test_t4_a_first_read_that_is_not_the_copy_is_never_rechecked(route):
    auth, _, clock, _, resolver = _world()
    kw = {"fresh": route == "fresh", "consequential": route == "consequential"}
    hook = require(_enforcer(), resolver, "orders:read", recheck=PROMOTIONS, **kw)
    auth.grants = [ONB]
    if route != "cold":
        await resolver.resolve(_User())                    # a warm copy the route must bypass
        auth.calls = 0
        clock.now += 1
    req, resp, _ = _request()
    error, lines = await _run(hook, req, resp)
    assert type(error) is OnboardingIncomplete
    assert auth.calls == 1 and lines == []


# ── T5, T6: auth cannot answer -> the ORIGINAL refusal ────────────────────────


class _Stub:
    """Resolver stub: pops one answer per call; an Exception is raised."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls: list[dict] = []

    async def resolve(self, user, *, consequential=False, fresh=False):
        self.calls.append({"consequential": consequential, "fresh": fresh})
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


def _principal(grants=(ONB,), source="copy", age=7.04, **kw):
    return Principal(
        user_ref="user-1", session_ref="sess-1", entitlements=list(grants),
        actor_type="CUSTOMER", session_kind="NORMAL", context_source=source,
        context_age_s=age, **kw,
    )


@pytest.mark.parametrize("exc", [
    AuthzUnavailable("down"), UpstreamTimeout("slow"), UpstreamBadResponse("bad"),
    AuthzMisconfigured("misconfigured"),
])
async def test_t5_when_auth_cannot_answer_the_original_refusal_stands(exc):
    stub = _Stub(_principal(), exc)
    hook = require(_enforcer(), stub, "orders:read", recheck=PROMOTIONS)
    req, resp, _ = _request()
    error, (line,) = await _run(hook, req, resp)
    assert type(error) is OnboardingIncomplete
    assert line["outcome"] == "no_answer" and line["result"] == type(exc).__name__
    assert stub.calls == [{"consequential": False, "fresh": False},
                          {"consequential": False, "fresh": True}]


async def test_t5c_a_reread_that_fails_outright_is_no_answer_never_a_500():
    """Code review on feat-51-recheck: an exception that is not an AuthzError -- a host wrapper
    resolver raising its own -- must not turn the refusal into a 500."""
    stub = _Stub(_principal(), RuntimeError("wrapper broke"))
    hook = require(_enforcer(), stub, "orders:read", recheck=PROMOTIONS)
    req, resp, _ = _request()
    error, (line,) = await _run(hook, req, resp)
    assert type(error) is OnboardingIncomplete
    assert line["outcome"] == "no_answer" and line["result"] == "RuntimeError"


async def test_t5d_a_host_cache_failing_on_the_rereads_write_is_no_answer():
    """The same, through the real resolver: the fresh fetch succeeds, then a host Cache (not
    RedisCache, which swallows transport failures) raises on writing the new copy."""
    class _FailingWrites(_Mem):
        broken = False

        async def set(self, key, value, ttl):
            if self.broken:
                raise ConnectionError("cache down")
            await super().set(key, value, ttl)

    auth, mem, clock = _Auth(), _FailingWrites(), _Clock()
    resolver = AuthServiceResolver(auth, TrustContextCache(mem, routine_ttl=60.0, clock=clock))
    hook = require(_enforcer(), resolver, "orders:read", recheck=PROMOTIONS)
    await _warm(auth, resolver, clock, grants=[ONB])
    auth.grants = [CUST]
    mem.broken = True
    req, resp, _ = _request()
    error, (line,) = await _run(hook, req, resp)
    assert type(error) is OnboardingIncomplete
    assert line["outcome"] == "no_answer" and line["result"] == "ConnectionError"
    assert auth.calls == 1


async def test_t5b_real_resolver_misconfigured_on_the_reread():
    auth, _, clock, _, resolver = _world()
    hook = require(_enforcer(), resolver, "orders:read", recheck=PROMOTIONS)
    await _warm(auth, resolver, clock, grants=[ONB])
    auth.next = AuthzMisconfigured("misconfigured")
    req, resp, _ = _request()
    error, (line,) = await _run(hook, req, resp)
    assert type(error) is OnboardingIncomplete
    assert line["outcome"] == "no_answer" and line["result"] == "AuthzMisconfigured"


async def test_t6_a_last_good_copy_served_for_the_reread_is_no_answer():
    auth, _, clock, _, resolver = _world()
    hook = require(_enforcer(), resolver, "orders:read", recheck=PROMOTIONS)
    await _warm(auth, resolver, clock, grants=[ONB])
    auth.next = AuthzUnavailable("down")
    req, resp, _ = _request()
    with capture_logs() as logs:
        with pytest.raises(OnboardingIncomplete):
            await hook(req, resp, None, {})
    (line,) = _rechecks(logs)
    assert line["outcome"] == "no_answer" and line["result"] == "last_good"
    assert auth.calls == 1


# ── T7-T10: never re-checked ──────────────────────────────────────────────────


@pytest.mark.parametrize("cause", ["operator_only", "shadow"])
async def test_t7_a_subject_refusal_a_fresh_read_cannot_change_is_never_rechecked(cause):
    if cause == "operator_only":
        principal = Principal(user_ref="op-1", entitlements=["AGENT_GRANT"], actor_type="OPERATOR",
                              actor_kind="AGENT", session_kind="NORMAL", context_source="copy")
        req, resp, _ = _request(actors=("OPERATOR",), subject="u-2")
    else:
        deleg = Delegation(ref="d", grant="CUSTOMER_IMPERSONATION_GRANT", subject_ref="u-9",
                           valid_until=FUTURE, case_ref="c-1")
        principal = Principal(user_ref="op-1", actor_type="OPERATOR", actor_kind="AGENT",
                              session_kind="SHADOW", delegations=(deleg,), context_source="copy")
        req, resp, _ = _request(actors=("CUSTOMER", "OPERATOR"), subject="u-2")
    stub = _Stub(principal, principal)
    hook = require(_enforcer(), stub, "orders:read", recheck=set(Recheck))
    error, lines = await _run(hook, req, resp)
    assert type(error) is SubjectNotReachable and error.cause == cause
    assert len(stub.calls) == 1 and lines == []


async def test_t8_an_actor_type_not_admitted_is_never_rechecked():
    stub = _Stub(_principal(), _principal())
    hook = require(_enforcer(), stub, "orders:read", recheck=set(Recheck))
    req, resp, _ = _request(actors=("OPERATOR",))
    error, lines = await _run(hook, req, resp)
    assert isinstance(error, falcon.HTTPRouteNotFound)
    assert len(stub.calls) == 1 and lines == []


async def test_t9_vary_is_appended_once_across_a_recheck():
    auth, _, clock, _, resolver = _world()
    hook = require(_enforcer(), resolver, "orders:read", recheck=PROMOTIONS)
    await _warm(auth, resolver, clock, grants=[CUST])
    auth.delegations = [_dlg()]
    req, resp, varies = _request(subject="u-2")
    error, (line,) = await _run(hook, req, resp)
    assert error is None and line["outcome"] == "overturned"
    assert varies == [("Vary", "Subject-Ref")]


async def test_t10_a_host_resolver_that_never_sets_context_source_is_never_rechecked():
    stub = _Stub(Principal(user_ref="user-1", entitlements=[ONB], actor_type="CUSTOMER",
                           session_kind="NORMAL"))
    hook = require(_enforcer(), stub, "orders:read", recheck=set(Recheck))
    req, resp, _ = _request()
    error, lines = await _run(hook, req, resp)
    assert type(error) is OnboardingIncomplete
    assert len(stub.calls) == 1 and lines == []


# ── T11-T12: which denials ────────────────────────────────────────────────────


@pytest.mark.parametrize("recheck, passes", [({Recheck.CAPABILITY_DENIED}, True), (PROMOTIONS, False)])
async def test_t11_capability_denied_is_selectable_but_not_a_promotion(recheck, passes):
    auth, _, clock, _, resolver = _world()
    hook = require(_enforcer(), resolver, "orders:write", recheck=recheck)
    await _warm(auth, resolver, clock, grants=[CUST])
    auth.grants = [CUST, PREM]
    req, resp, _ = _request()
    error, lines = await _run(hook, req, resp)
    if passes:
        assert error is None and [e["outcome"] for e in lines] == ["overturned"]
        assert auth.calls == 1
        assert req.context.principal.opened_by == PREM
    else:
        assert type(error) is CapabilityDenied
        assert auth.calls == 0 and lines == []
        assert req.context.principal.opened_by is None      # T22


async def test_t12_a_delegation_added_since_the_copy_is_picked_up_from_the_fresh_read():
    auth, _, clock, _, resolver = _world()
    hook = require(_enforcer(), resolver, "orders:read", recheck=PROMOTIONS)
    await _warm(auth, resolver, clock, grants=[CUST])
    auth.delegations = [_dlg("u-2", ref="dlg_9")]
    req, resp, _ = _request(subject="u-2")
    error, (line,) = await _run(hook, req, resp)
    assert error is None and line["outcome"] == "overturned"
    principal = req.context.principal
    assert (principal.subject_ref, principal.opened_by, principal.opened_by_delegation) == (
        "u-2", DELEG, "dlg_9")


async def test_t12b_a_subject_without_a_live_delegation_is_confirmed():
    auth, _, clock, _, resolver = _world()
    hook = require(_enforcer(), resolver, "orders:read", recheck=PROMOTIONS)
    await _warm(auth, resolver, clock, grants=[CUST])
    req, resp, _ = _request(subject="u-2")
    error, (line,) = await _run(hook, req, resp)
    assert type(error) is SubjectNotReachable and error.cause == "no_live_delegation"
    assert line["outcome"] == "confirmed"


# ── T13-T14: the resolver contract ────────────────────────────────────────────


class _Old:
    """The 0.9.x shape: no `fresh`, no **kwargs."""

    def __init__(self, inner):
        self.inner = inner

    async def resolve(self, user, *, consequential=False):
        return await self.inner.resolve(user, consequential=consequential)


class _Wrapper:
    def __init__(self, inner):
        self.inner = inner

    async def resolve(self, user, **kw):
        return await self.inner.resolve(user, **kw)


def test_t13a_a_resolver_without_fresh_is_refused_at_import_when_recheck_is_set():
    *_, resolver = _world()
    with pytest.raises(ValueError, match=r"recheck=.*fresh=.*Resolver"):
        require(_enforcer(), _Old(resolver), "orders:read", recheck=PROMOTIONS)


async def test_t13b_and_it_is_accepted_when_recheck_is_none():
    *_, resolver = _world()
    hook = require(_enforcer(), _Old(resolver), "orders:read", recheck=NONE)
    req, resp, _ = _request()
    await hook(req, resp, None, {})
    assert req.context.principal.opened_by == CUST


def test_t13c_a_resolver_taking_kwargs_is_accepted():
    *_, resolver = _world()
    require(_enforcer(), _Wrapper(resolver), "orders:read", recheck=PROMOTIONS)


async def test_t14_a_wrapper_forwarding_kwargs_is_rechecked_and_overturned():
    auth, _, clock, _, resolver = _world()
    hook = require(_enforcer(), _Wrapper(resolver), "orders:read", recheck=PROMOTIONS)
    await _warm(auth, resolver, clock, grants=[ONB])
    auth.grants = [CUST]
    req, resp, _ = _request()
    error, (line,) = await _run(hook, req, resp)
    assert error is None and line["outcome"] == "overturned"


# ── T15-T18: what the re-read can answer ──────────────────────────────────────


async def test_t15_a_first_read_served_last_good_is_not_rechecked():
    auth, _, clock, _, resolver = _world(routine_ttl=60)
    hook = require(_enforcer(), resolver, "orders:read", recheck=PROMOTIONS)
    await _warm(auth, resolver, clock, grants=[ONB])
    clock.now += 600                                        # the copy is past routine_ttl
    auth.next = AuthzUnavailable("down")
    req, resp, _ = _request()
    with capture_logs():
        error, lines = await _run(hook, req, resp)
    assert type(error) is OnboardingIncomplete
    assert auth.calls == 1 and lines == []


@pytest.mark.parametrize("answer", [SessionMiss("404"), SessionMiss("410")])
async def test_t16_auth_answering_session_miss_stands_and_forgets_the_copy(answer):
    auth, _, clock, cache, resolver = _world()
    hook = require(_enforcer(), resolver, "orders:read", recheck=PROMOTIONS)
    await _warm(auth, resolver, clock, grants=[ONB])
    auth.next = answer
    req, resp, _ = _request()
    error, (line,) = await _run(hook, req, resp)
    assert type(error) is SessionMiss
    assert line["outcome"] == "changed" and line["result"] == "SessionMiss"
    assert await cache.read("sess-1") is None


async def test_t17_a_superseded_token_on_the_reread_stands():
    auth, _, clock, _, resolver = _world()
    hook = require(_enforcer(), resolver, "orders:read", recheck=PROMOTIONS)
    await _warm(auth, resolver, clock, grants=[ONB])
    auth.current_jti = "jti-new"
    req, resp, _ = _request()
    req.context.user = _User(jti="jti-old")
    error, (line,) = await _run(hook, req, resp)
    assert type(error) is TokenSuperseded
    assert line["outcome"] == "changed" and line["result"] == "TokenSuperseded"


async def test_t18_a_grant_missing_from_the_register_on_the_reread_is_a_503():
    auth, _, clock, _, resolver = _world()
    hook = require(_enforcer(), resolver, "orders:read", recheck=PROMOTIONS)
    await _warm(auth, resolver, clock, grants=[ONB])
    auth.grants = [CUST, "NOT_REGISTERED"]
    req, resp, _ = _request()
    error, (line,) = await _run(hook, req, resp)
    assert type(error) is AuthzUnavailable
    assert line["outcome"] == "changed" and line["result"] == "AuthzUnavailable"


# ── T19: the log line ─────────────────────────────────────────────────────────


async def test_t19_every_line_carries_exactly_the_documented_fields_and_no_personal_data():
    base = {"outcome", "denial", "capability", "uri_template", "copy_age_s"}
    seen: dict[str, dict] = {}

    # overturned (T1), confirmed (T3), changed (T16)
    for name, setup in (
        ("overturned", lambda a: setattr(a, "grants", [CUST])),
        ("confirmed", lambda a: None),
        ("changed", lambda a: setattr(a, "next", SessionMiss("gone"))),
    ):
        auth, _, clock, _, resolver = _world()
        hook = require(_enforcer(), resolver, "orders:read", recheck=PROMOTIONS)
        await _warm(auth, resolver, clock, grants=[ONB])
        setup(auth)
        req, resp, _ = _request()
        seen[name] = (await _run(hook, req, resp))[1][0]
    # no_answer (T5, T6)
    stub = _Stub(_principal(), AuthzUnavailable("down"))
    seen["no_answer"] = (await _run(
        require(_enforcer(), stub, "orders:read", recheck=PROMOTIONS), *_request()[:2]))[1][0]
    auth, _, clock, _, resolver = _world()
    await _warm(auth, resolver, clock, grants=[ONB])
    auth.next = AuthzUnavailable("down")
    with capture_logs() as logs:
        with pytest.raises(OnboardingIncomplete):
            await require(_enforcer(), resolver, "orders:read", recheck=PROMOTIONS)(
                *_request()[:2], None, {})
    seen["last_good"] = _rechecks(logs)[0]

    for name, line in seen.items():
        keys = set(line) - {"event", "log_level"}
        want = base | ({"result"} if name in ("changed", "no_answer", "last_good") else set())
        assert keys == want, name
        assert not any(v in SECRETS for v in line.values()), name
    assert seen["overturned"]["copy_age_s"] == 1.0
    assert seen["overturned"]["denial"] == "OnboardingIncomplete"
    assert seen["overturned"]["capability"] == "orders:read"
    assert seen["overturned"]["uri_template"] == "/v1/orders"


async def test_t19b_the_line_is_logged_by_the_authz_logger_at_info():
    stub = _Stub(_principal(), AuthzUnavailable("down"))
    hook = require(_enforcer(), stub, "orders:read", recheck=PROMOTIONS)
    (line,) = (await _run(hook, *_request()[:2]))[1]
    assert line["log_level"] == "info"


# ── T20: cause never reaches the response ─────────────────────────────────────


def test_t20_the_three_causes_render_one_response():
    def render(cause):
        e = SubjectNotReachable("because", cause=cause)
        req = SimpleNamespace(context=SimpleNamespace(), get_header=lambda n: None,
                              path="/x", method="GET")
        resp = SimpleNamespace(set_header=lambda *a: None)
        render_falcon_auth_error(req, resp, e)
        assert "cause" not in e.extras and "cause" not in e.wire_extras()
        return resp.status, resp.media

    results = {repr(render(c)) for c in ("operator_only", "shadow", "no_live_delegation")}
    assert len(results) == 1
    assert "PLAT0008" in results.pop()


# ── T21: the principal's provenance ───────────────────────────────────────────


async def test_t21_the_resolver_records_where_its_context_came_from():
    auth, _, clock, _, resolver = _world()
    p = await resolver.resolve(_User())
    assert (p.context_source, p.context_age_s) == ("fresh", 0.0)
    clock.now += 42
    p = await resolver.resolve(_User())
    assert (p.context_source, p.context_age_s) == ("copy", 42)
    clock.now += 500
    auth.next = AuthzUnavailable("down")
    with capture_logs():
        p = await resolver.resolve(_User())
    assert (p.context_source, p.context_age_s) == ("last_good", 542)
    assert replace(p, context_source="fresh", context_age_s=0.0) == p
    assert Principal(user_ref="u").context_source == "fresh"
    assert not math.isnan(p.context_age_s)


def test_the_recheck_names_are_exported_and_the_set_is_closed():
    import falcon_auth
    assert falcon_auth.Recheck is Recheck
    assert NONE == frozenset()
    assert PROMOTIONS == {Recheck.ONBOARDING_INCOMPLETE, Recheck.NO_LIVE_DELEGATION}


# ── T22: what is left on the request ─────────────────────────────────────────


async def test_t22_the_principal_left_on_the_request_is_the_fresh_one_only_when_overturned():
    auth, _, clock, _, resolver = _world()
    hook = require(_enforcer(), resolver, "orders:read", recheck=PROMOTIONS)
    await _warm(auth, resolver, clock, grants=[ONB])
    auth.grants = [CUST]
    req, resp, _ = _request()
    await hook(req, resp, None, {})
    assert req.context.principal.opened_by == CUST
    assert req.context.principal.context_source == "fresh"
