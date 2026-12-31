"""falcon-auth#54: `Principal.blocks`, the fraud blocks auth reports on the trust context.

    feed says []                      ()      auth looked, and there is no block
    feed says ["USER", ...]           a tuple of the same values, in the feed's order
    a value this package never saw    passed through: which blocks matter is the service's decision
    feed doesn't carry the field      None    auth didn't say -- ⛔ never ()
    the same, read from the cache     unchanged: absent stays absent

The package refuses nothing on it. The absence is kept visible so that the service can: a missing
field turned into an empty one would switch a fraud check off without a sign.
"""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from falcon_auth.adapters.hooks import require
from falcon_auth.adapters.middleware import ACTOR_TYPES_ATTR
from falcon_auth.entitlement import build_enforcer
from falcon_auth.entitlement.grants import GrantRow
from falcon_auth.entitlement.resolver import AuthServiceResolver, GrantAllResolver
from falcon_auth.errors import AuthzUnavailable
from falcon_auth.principal import Principal
from falcon_auth.trustcontext import TrustContext, TrustContextCache

CTX = {
    "session_ref": "sess-1",
    "user_ref": "user-1",
    "client_ref": "client-1",
    "device_ref": "device-1",
    "session_state": 1,
    "device_trust_level": 3,
    "session_trust_level": 1,
    "trust_elevated_until": None,
    "grants": ["CUSTOMER_GRANT"],
    "actor_type": "CUSTOMER",
    "session_kind": "NORMAL",
    "delegations": [],
}
ABSENT = object()

# what the feed carries -> what the principal must say
CASES = [
    pytest.param([], (), id="no-block"),
    pytest.param(["USER"], ("USER",), id="user"),
    pytest.param(["DEVICE"], ("DEVICE",), id="device"),
    pytest.param(["USER", "DEVICE"], ("USER", "DEVICE"), id="both"),
    pytest.param(["SOMETHING_NEWER"], ("SOMETHING_NEWER",), id="a-value-added-later"),
    pytest.param(ABSENT, None, id="absent"),
]


def _feed(blocks: object) -> dict:
    return dict(CTX) if blocks is ABSENT else {**CTX, "blocks": blocks}


class _Mem:
    def __init__(self):
        self.store: dict[str, str] = {}

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, ttl):
        self.store[key] = value


class _Auth:
    def __init__(self, blocks: object):
        self.calls = 0
        self.blocks = blocks
        self.down = False

    async def fetch(self, session_ref, *, user_ref):
        self.calls += 1
        if self.down:
            raise AuthzUnavailable("auth is down")
        return TrustContext.from_feed(_feed(self.blocks))


class _User:
    id = "user-1"

    def get(self, key):
        return {"sid": "sess-1"}.get(key)


class _Clock:
    now = 1_000_000.0

    def __call__(self):
        return self.now


def _setup(blocks: object):
    auth, mem, clock = _Auth(blocks), _Mem(), _Clock()
    return auth, mem, clock, AuthServiceResolver(auth, TrustContextCache(mem, clock=clock))


# ── a fresh read ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize(("sent", "seen"), CASES)
async def test_a_fresh_read_puts_the_feeds_blocks_on_the_principal(sent, seen):
    *_, resolver = _setup(sent)
    principal = await resolver.resolve(_User(), consequential=True)
    assert principal.blocks == seen
    assert principal.context_source == "fresh"


async def test_a_consequential_read_sees_a_block_the_routine_copy_has_not():
    """Why a service that refuses payments on this field declares the operation consequential."""
    auth, _, _, resolver = _setup([])
    await resolver.resolve(_User())
    auth.blocks = ["USER"]                                           # placed after the copy was taken
    assert (await resolver.resolve(_User())).blocks == ()            # routine: the copy, out of date
    assert (await resolver.resolve(_User(), consequential=True)).blocks == ("USER",)


# ── the stored copy, read both ways ──────────────────────────────────────────


@pytest.mark.parametrize(("sent", "seen"), CASES)
async def test_the_routine_copy_says_what_the_feed_said(sent, seen):
    auth, _, _, resolver = _setup(sent)
    await resolver.resolve(_User())
    principal = await resolver.resolve(_User())
    assert (auth.calls, principal.context_source) == (1, "copy")     # served from the cache
    assert principal.blocks == seen


@pytest.mark.parametrize(("sent", "seen"), CASES)
async def test_the_last_good_copy_says_what_the_feed_said(sent, seen):
    auth, _, clock, resolver = _setup(sent)
    await resolver.resolve(_User())
    clock.now += 61                                                  # past the routine window
    auth.down = True
    principal = await resolver.resolve(_User())
    assert principal.context_source == "last_good"
    assert principal.blocks == seen


async def test_an_absent_field_is_not_written_into_the_copy():
    """Another worker, or another version, reading the copy must see the absence too."""
    _, mem, _, resolver = _setup(ABSENT)
    await resolver.resolve(_User())
    (stored,) = mem.store.values()
    assert "blocks" not in json.loads(stored)


async def test_an_empty_list_is_written_into_the_copy():
    _, mem, _, resolver = _setup([])
    await resolver.resolve(_User())
    (stored,) = mem.store.values()
    assert json.loads(stored)["blocks"] == []


# ── through the gate ─────────────────────────────────────────────────────────


@pytest.mark.parametrize(("sent", "seen"), CASES)
async def test_the_handler_sees_blocks_and_the_gate_refuses_nothing_on_them(sent, seen):
    """``require`` rebuilds the principal to say which grant opened the route; ``blocks`` survives
    that, and no value of it -- nor its absence -- closes the route."""
    *_, resolver = _setup(sent)
    enforcer = build_enforcer(
        {"orders:create": "ORDERS_CUSTOMER"},
        expansion={"CUSTOMER_GRANT": ["ORDERS_CUSTOMER"]},
        grants={
            "CUSTOMER_GRANT": GrantRow("CUSTOMER", "self"),
            "ONBOARDING_GRANT": GrantRow("CUSTOMER", "self"),
        },
    )
    hook = require(enforcer, resolver, "orders:create", consequential=True)
    req = SimpleNamespace(
        context=SimpleNamespace(user=_User()),
        uri_template="/v1/orders",
        get_header=lambda _name: None,
    )
    setattr(req.context, ACTOR_TYPES_ATTR, frozenset({"CUSTOMER"}))
    await hook(req, SimpleNamespace(append_header=lambda *_: None), None, {})
    assert req.context.principal.opened_by == "CUSTOMER_GRANT"       # it was rebuilt
    assert req.context.principal.blocks == seen


# ── the edges ────────────────────────────────────────────────────────────────


def test_a_principal_built_without_a_feed_says_nothing():
    assert Principal(user_ref="user-1").blocks is None


async def test_the_dev_resolver_has_no_feed_so_it_says_nothing():
    dev = GrantAllResolver(["CUSTOMER_GRANT"], actor_type="CUSTOMER")
    assert (await dev.resolve(_User())).blocks is None


def test_null_reads_as_absent():
    """Not a value the schema allows; a consumer that refuses on absence refuses on it too."""
    assert TrustContext.from_feed({**CTX, "blocks": None}).blocks is None


@pytest.mark.parametrize("bad", ["USER", {"USER": True}, [1], [None], True])
def test_a_malformed_field_fails_the_read(bad):
    """Never coerced: a wrong shape is an unusable answer, not "no block"."""
    with pytest.raises(ValidationError):
        TrustContext.from_feed({**CTX, "blocks": bad})
