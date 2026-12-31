"""Layer 3: turn an authenticated identity into the entitlements it holds.

Three levels, per C-038, and this module is where the first becomes the second:

    grant         auth's word    coarse, estate-wide, the slowest-moving
    entitlement   this service   fine-grained, what a principal holds HERE
    capability    the route      what an endpoint demands -- enforcer.py's business

The feed carries GRANTS, and they travel to the gate as-is. The grant -> entitlement expansion
is NOT performed here any more: it is `g` rows in the same casbin policy set as the capability
gate, so one `Enforce(grant, capability)` walks both hops (RUL-075, Q119). A service adding or
retiring routes changes its own entitlements and capabilities and never the grant vocabulary at
auth -- that separation is the whole reason the middle level exists.

Entitlements are resolved **server-side**, never read off the token. §4 gives two reasons and the
second is decisive: a claim the service acts on is authorization data whatever it is named, and if it
rides the token then **revocation becomes token lifetime** -- suspend a compromised user and they
keep transacting until it expires. For a service that moves money that is the wrong failure mode.

ONE principal kind arrives here: a JWT user, whose grants are looked up at the trust source
by `sid`.

REMOVED: a second branch resolved an "api-key service account" whose entitlements came from
its own configuration. It served an authentication method that does not exist. C-038's set of
per-plane methods is closed -- JWT on the user plane, mTLS on the service plane, HMAC or a
one-shot token on callbacks, nothing on public -- and api-key is not among them. Neither
consuming service registers an api-key authenticator, and orders removed its own: the key
lived in a committed settings file, so it was baked into the image and present in git history,
and its single entry held the one entitlement that switches the ownership layer off.

The capability it provided is real and has moved rather than gone. A peer backend reading
across parties now authenticates by certificate on the SERVICE plane, where the CN allow-list
carries its capabilities directly (C-018, C-038 Q93). The two vocabularies never meet, which
is the point: a service account resolving entitlements through the USER-plane resolver is the
collapse C-033 forbids.

The composition was `expand(granted) ∩ permitted_by(local_subject_state)`. The first half has
moved; the second stays, and the reason they part company is that only one of them is policy:

- **`expand` is gone from here.** It is `g` rows now -- reviewable data in the policy set, not a
  hand-written callable (RUL-075). The parameter is still accepted and REFUSES a callable rather
  than ignoring one, so a host that supplies an expansion is told where it went instead of
  watching it silently stop applying. Pass the mapping to `build_enforcer(expansion=...)`.

- **`veto` stays, and is now the ONLY subtractive lever in the whole model.** Grants compose as
  a union and are additive-only -- there is no deny effect anywhere in the policy -- so a
  suspension can never be expressed as a grant or as the absence of one. It is this service's
  own record of whether the subject is active, suspended or closed. A host with no subject
  aggregate supplies none, and should say so in its build status rather than pretend the layer
  is enforced.
"""
import hashlib
import hmac
import math
from collections.abc import Callable
from typing import (
    Any,
    Protocol,
)

from structlog import get_logger

from ..errors import (
    AuthzUnavailable,
    SessionMiss,
    TokenSuperseded,
    Unauthenticated,
)
from ..principal import ContextSource, Principal
from ..trustcontext import (
    SESSION_STATE_ENABLED,
    TrustContext,
    TrustContextCache,
    TrustContextClient,
)

__all__ = (
    "AuthenticatedUser",
    "AuthServiceResolver",
    "DEFAULT_JTI_STALENESS",
    "GrantAllResolver",
    "Resolver",
    "check_current_jti",
)

logger = get_logger("authz")

DEFAULT_SESSION_CLAIM = "sid"

#: The token claim the current-token check reads off the principal. The verifier forwards it
#: unconditionally (`identity.jwks.ALWAYS_FORWARDED`).
JTI_CLAIM = "jti"

#: C-078 §5 / RUL-264 Q-J5: the oldest trust context, in seconds, the current-token check may rely
#: on. Default 60. It also bounds the routine copy (`TrustContextCache.routine_ttl`), so a longer
#: routine TTL never weakens the check. ⚠ The last-good copy served in an outage can be up to
#: 900 s old (`DEFAULT_LAST_GOOD_TTL`); the check judges it by the age `_context` returns.
DEFAULT_JTI_STALENESS = 60.0


class AuthenticatedUser(Protocol):
    """Structural view of whatever the host's authn hook puts on the request.

    Matched by `falcon_utils.auth_v2.UserAPIProto` without the package depending on it, so a host
    with a different authn library needs no adapter.
    """

    @property
    def id(self) -> Any: ...
    @property
    def type(self) -> Any: ...
    def get(self, key: str) -> Any: ...

    # `type` is part of the object the authenticator builds and is kept here so the Protocol
    # still describes it -- but NOTHING in this module reads it. The branch that did resolved
    # an api-key service account, and it is gone; see the module docstring.


class Resolver(Protocol):
    async def resolve(
        self, user: AuthenticatedUser, *, consequential: bool = False, fresh: bool = False
    ) -> Principal: ...


class AuthServiceResolver:
    """Resolves against the trust source: fresh for consequential, cached within a TTL for routine,
    last-good for routine when the source is down (C-017, C-079 §6 and §8)."""

    def __init__(
        self,
        client: TrustContextClient,
        cache: TrustContextCache,
        *,
        expand: None = None,
        veto: Callable[[str, list[str]], list[str]] | None = None,
        session_claim: str = DEFAULT_SESSION_CLAIM,
        jti_staleness: float = DEFAULT_JTI_STALENESS,
        strict_current_jti: bool = False,
    ) -> None:
        """
        :param jti_staleness: the oldest trust context, seconds, the current-token check relies
            on (C-078 §5, default 60). It also caps the routine cache read. Older -- only a
            last-good copy served during an outage can be -- and the check cannot be made:
            lenient, it logs and passes; strict, it is ``AuthzUnavailable`` (503), never a 401,
            because the token is not proven wrong.
        :param strict_current_jti: the rollout switch (RUL-265 Q-J8). Off (lenient): a feed with
            no ``current_jti`` logs and passes. On -- once auth emits the field -- the check must
            be made: see :func:`check_current_jti` for what a missing ``current_jti`` answers.
            A token whose ``jti`` differs from a present ``current_jti`` is refused either way.
        """
        if not jti_staleness >= 0:
            raise ValueError(f"jti_staleness must be >= 0, got {jti_staleness!r}")
        if expand is not None:
            raise ValueError(
                "the grant -> entitlement expansion is no longer a callable (C-038/RUL-075): "
                "it is `g` rows in the same policy set as the capability gate. Pass the mapping "
                "to build_enforcer(expansion={grant: [entitlement, ...]}) instead. Refusing "
                "rather than ignoring, so an expansion that stops applying is not silent"
            )
        self._client = client
        self._cache = cache
        self._veto = veto
        self._session_claim = session_claim
        self._jti_staleness = jti_staleness
        self._strict_current_jti = strict_current_jti

    async def resolve(
        self, user: AuthenticatedUser, *, consequential: bool = False, fresh: bool = False
    ) -> Principal:
        """Resolve `user` to a `Principal`.

        `consequential` marks an operation for which the entitlement *is* the control (C-017): its
        trust context is read FRESH, and when the source is down it fails closed. A routine one
        may be served the cached copy within the cache's `routine_ttl`, and the last-good copy
        when the source is down (C-079 §6, §8).

        `fresh` forces a fresh read for a routine operation too (C-079 §6: a service "may always
        pull fresh"). It bypasses the routine copy only; what happens when the source is DOWN is
        still the consequence class's to decide -- pass `consequential=True` to fail closed.

        Then the current-token check (C-078 §5, :func:`check_current_jti`), against a context no
        older than ``jti_staleness``: the routine copy is bounded by it too, so a ``routine_ttl``
        above ``jti_staleness`` never weakens the check (falcon-auth#42 row 4).
        """
        session_ref = user.get(self._session_claim)
        if not session_ref:
            # No session claim: an invalid TOKEN, not an authorization refusal (C-078 §6: a missing
            # required claim is 401 PLAT0101). The verifier's floor refuses such a token before it
            # gets here; this stays for a principal built some other way.
            await logger.awarning("no session claim on the token; refusing", claim=self._session_claim)
            raise Unauthenticated("token carries no session reference")

        context, age, source = await self._context(
            str(session_ref), str(user.id), consequential=consequential,
            max_age=0.0 if fresh else self._jti_staleness,
        )
        _assert_session_live(context)
        try:
            await check_current_jti(
                user.get(JTI_CLAIM), context, age=age,
                jti_staleness=self._jti_staleness, strict=self._strict_current_jti,
            )
        except TokenSuperseded:
            if age <= 0:
                raise
            # A mismatch against a COPY proves only that the two differ, not which is newer: a
            # client that refreshed after the copy was written holds a token the copy has never
            # heard of. Superseded is auth's answer to give, so ask it once, fresh -- as a
            # consequential read, so an outage now is 503 (C-066 §2: indeterminate, never a guess)
            # rather than a refusal of a token that may be the current one. The fresh read
            # rewrites the copy, so the next request is served from it again.
            context, age, source = await self._context(
                str(session_ref), str(user.id), consequential=True, max_age=0.0,
            )
            _assert_session_live(context)
            await check_current_jti(
                user.get(JTI_CLAIM), context, age=age,
                jti_staleness=self._jti_staleness, strict=self._strict_current_jti,
            )
        return self._principal(context, source, age)

    def _principal(self, context: TrustContext, source: ContextSource, age: float) -> Principal:
        return Principal(
            user_ref=context.user_ref,
            entitlements=self._compose(context.user_ref, list(context.grants)),
            session_ref=context.session_ref,
            session_trust_level=context.session_trust_level,
            device_trust_level=context.device_trust_level,
            trust_elevated_until=context.trust_elevated_until,
            actor_type=context.actor_type,
            actor_kind=context.actor_kind,
            session_kind=context.session_kind,
            delegations=tuple(context.delegations),
            # `is None`, never truthiness: an absent field and an empty one mean different things.
            blocks=None if context.blocks is None else tuple(context.blocks),
            context_source=source, context_age_s=age,
        )

    # ── the composition, now one half ────────────────────────────────────────────

    def _compose(self, user_ref: str, granted: list[str]) -> list[str]:
        """The grants, minus whatever this service's own record of the subject removes.

        The expansion half is gone -- it is `g` rows in the policy -- so what the principal
        carries is the grants themselves, and the gate resolves them. The veto is all that is
        left to apply here, and it is the only subtractive lever in the model.
        """
        return self._veto(user_ref, granted) if self._veto is not None else granted

    # ── §10: freshness, and what happens when the source is down ─────────────────

    async def _context(
        self, session_ref: str, user_ref: str, *, consequential: bool,
        max_age: float | None = None,
    ) -> tuple[TrustContext, float, ContextSource]:
        """The session's trust context, its age in seconds, and where it came from.

        The age is ``0.0`` for a fresh fetch, the real age of a cached or last-good copy, and
        ``math.inf`` when unknown (a copy written by 0.9.x). The source is ``"fresh"`` for a fetch,
        ``"copy"`` for the routine copy, ``"last_good"`` for the copy served while auth is down.

        ``max_age`` tightens the ROUTINE read only: a cached copy is served while younger than
        ``min(routine_ttl, max_age)``; ``0`` forces a fresh read. It does not bound the
        last-good copy -- that is the outage path, and the caller judges it by the age returned.
        """
        if not consequential:
            bound = self._cache.routine_ttl if max_age is None \
                else min(self._cache.routine_ttl, max_age)
            cached = await self._cached(session_ref) if bound > 0 else None
            if cached is not None and cached[1] < bound:
                return cached[0].project(), cached[1], "copy"
        try:
            context = await self._client.fetch(session_ref, user_ref=user_ref)
        except SessionMiss:
            # Auth DENIED the session. Its copy must not outlive the denial, or the next routine
            # read serves it from cache, or the next outage serves it as last-good (falcon-auth#30).
            await self._forget(session_ref)
            raise
        except AuthzUnavailable:
            if consequential:
                # The entitlement IS the control here. Fail closed.
                raise
            last_good = await self._cache.read(session_ref)
            if last_good is None:
                raise
            context, age = last_good
            await logger.awarning(
                "trust source unreachable; serving last-good grants for a routine operation",
                session_ref_hash=_ref_hash(session_ref),
                age_s=None if math.isinf(age) else round(age, 1),
            )
            return context.project(), age, "last_good"

        if context.session_state == SESSION_STATE_ENABLED:
            await self._cache.write(context)
        else:
            # Revoked, but answered 200 (see `_assert_session_live`): never a copy to serve.
            await self._forget(session_ref)
        return context, 0.0, "fresh"

    async def _cached(self, session_ref: str) -> tuple[TrustContext, float] | None:
        """The routine copy, or None. A cache that fails is a miss: the read goes to auth."""
        try:
            return await self._cache.read(session_ref)
        except Exception as e:  # noqa: BLE001 -- an optimisation failing must not refuse anyone
            await logger.awarning(
                "trust-context cache read failed; reading fresh",
                session_ref_hash=_ref_hash(session_ref), error=str(e),
            )
            return None

    async def _forget(self, session_ref: str) -> None:
        try:
            await self._cache.forget(session_ref)
        except Exception as e:  # noqa: BLE001 -- the denial stands whatever the cache does
            await logger.aerror(
                "could not destroy an ended session's last-good copy",
                session_ref_hash=_ref_hash(session_ref), error=str(e),
            )


def _ref_hash(ref: str) -> str:
    """A log-safe stand-in for a session reference: correlatable, not replayable."""
    return hashlib.sha256(ref.encode()).hexdigest()[:16]


def _assert_session_live(context: TrustContext) -> None:
    """Refuse a session that is not ENABLED.

    Auth does not 404 a revoked session. `revoke` sets `state = REVOKED`, and the trust-context
    read filters on `is_active` only -- so it answers **200** with `session_state = 2` and every
    other field populated. A consumer that reads only the trust fields therefore keeps serving a
    session the user has logged out of, or that an operator has killed.

    `SessionMiss`, not a new error: from the caller's side a revoked session IS gone, and the
    recovery is identical -- re-authenticate, do not retry, do not raise a challenge.
    """
    if context.session_state != SESSION_STATE_ENABLED:
        raise SessionMiss(
            "session is not enabled",
            session_state=context.session_state,
        )


async def check_current_jti(
    token_jti: Any,
    context: TrustContext,
    *,
    age: float,
    jti_staleness: float = DEFAULT_JTI_STALENESS,
    strict: bool = False,
) -> None:
    """C-078 §5: refuse a token that is not the session's CURRENT token. Returns, or raises.

    ``age`` is how old ``context`` is, seconds (``0.0`` fresh, ``math.inf`` unknown).

    =====================================  ==========================  ===========================
    case                                   lenient (rollout)           strict
    =====================================  ==========================  ===========================
    ``age > jti_staleness``                log, pass                   ``AuthzUnavailable`` 503
    feed has no ``current_jti`` field      log, pass                   ``AuthzUnavailable`` 503
    ``current_jti`` is null                log, pass                   ``TokenSuperseded`` 401
    the token carries no ``jti``           ``Unauthenticated`` 401 [1] ``Unauthenticated`` 401
    ``jti != current_jti``                 ``TokenSuperseded`` 401     ``TokenSuperseded`` 401
    =====================================  ==========================  ===========================

    [1] only when there is a ``current_jti`` to compare it with; strict, always.

    - **Too old** is the dependency failing, not the token: the token is not proven wrong, so
      ⛔ never a 401. Strict refuses as auth being unavailable (C-066 §3).
    - **No field** means the feed predates auth#365 -- strict was switched on before auth
      deployed: an outage-shaped misconfiguration, so 503, and the client's refresh would not
      fix it. **Null** is auth's own answer for a session last minted before its column existed:
      the token in hand predates it, and a refresh mints one auth names -- so ``PLAT0108``.
    - **No ``jti`` on the token** is a missing required claim, ``PLAT0101`` (C-078 §6). The
      verifier's floor refuses it first; this covers a principal built some other way.
    - **Superseded** is ``PLAT0108`` (C-078 §6): refresh, or retry with the token already held.
    """
    if strict and not token_jti:
        raise Unauthenticated("token carries no jti")
    if age > jti_staleness:
        if strict:
            raise AuthzUnavailable(
                "the trust context is too old for the current-token check",
                age=age, jti_staleness=jti_staleness,
            )
        await logger.awarning(
            "current-token check skipped: trust context too old",
            age=age, jti_staleness=jti_staleness,
            session_ref_hash=_ref_hash(context.session_ref),
        )
        return
    current = context.current_jti
    if current is None:
        if not strict:
            await logger.awarning(
                "current-token check skipped: the trust context names no current_jti",
                session_ref_hash=_ref_hash(context.session_ref),
            )
            return
        if "current_jti" not in context.model_fields_set:
            raise AuthzUnavailable("the trust-context feed carries no current_jti (strict check)")
        raise TokenSuperseded("the session names no current token; refresh")
    if not token_jti:
        raise Unauthenticated("token carries no jti")
    if not hmac.compare_digest(str(token_jti).encode(), current.encode()):
        await logger.ainfo(
            "superseded token refused", session_ref_hash=_ref_hash(context.session_ref),
        )
        raise TokenSuperseded("the token is not the session's current token")


class GrantAllResolver:
    """Grants a FIXED entitlement set to EVERY caller, without contacting the trust source.

    **DEV/TEST ONLY. Wiring this in production makes every authenticated caller a superuser.**
    It must be gated behind an explicit, default-off flag at the composition root, and the host must
    log loudly at startup when it is on.

    **What it exists for.** Entitlements resolve from the auth service, so a developer with no auth
    service reachable — or, more commonly, whose certificate has not yet been granted the read scope
    — gets `503 authz_unavailable` on every gated route. That is the correct production behaviour and
    a useless local one. This short-circuits layer 3 so the rest of the stack stays exercisable.

    **What it deliberately does NOT do — and this is the important part.** It keeps each caller's own
    `user_ref`. It would be simpler to resolve every request to one fixed dev subject, and that is a
    trap: object ownership (§7) compares the *caller's* ref to the object's owner, so a single-subject
    resolver silently makes every object look like it belongs to the same person. Ownership bugs then
    become invisible in dev and appear in production. Grant-all is about **entitlements only**;
    identity, and therefore layer 4, stays real and stays testable across several people.

    The trust fields stay `None`: this resolver knows nothing about assurance, and reporting a
    fabricated trust level would let an assurance rule silently pass in dev on evidence that does not
    exist.

    **Actor type (falcon-auth#28).** A route declares the actor types it admits (C-052), so a
    principal with none reaches no user-plane route through :func:`~falcon_auth.adapters.hooks.require`.
    Pass ``actor_type`` (and ``actor_kind`` for an OPERATOR) to say who the dev caller is; the
    session is NORMAL with no delegations. Under ``require`` the fixed list is matched as GRANTS
    against the register, so it names grants of that actor type -- ``["CUSTOMER_GRANT"]`` -- and a
    name outside the register is the same 503 a live feed would get.
    """

    def __init__(
        self,
        entitlements: list[str],
        *,
        actor_type: str | None = None,
        actor_kind: str | None = None,
    ) -> None:
        if actor_type not in (None, "CUSTOMER", "OPERATOR"):
            raise ValueError(
                f"a user-plane caller is CUSTOMER or OPERATOR (C-052), not {actor_type!r}"
            )
        if (actor_type == "OPERATOR") != (actor_kind is not None):
            raise ValueError("actor_kind is given iff actor_type is OPERATOR (C-052 §2)")
        if actor_kind not in (None, "AGENT", "ADMIN", "EXTERNAL"):
            raise ValueError(f"an operator is AGENT, ADMIN or EXTERNAL, not {actor_kind!r}")
        self._entitlements = list(entitlements)
        self._actor_type = actor_type
        self._actor_kind = actor_kind

    async def resolve(
        self, user: AuthenticatedUser, *, consequential: bool = False, fresh: bool = False
    ) -> Principal:
        return Principal(
            user_ref=str(user.id),
            entitlements=list(self._entitlements),
            actor_type=self._actor_type,
            actor_kind=self._actor_kind,
            session_kind="NORMAL" if self._actor_type is not None else None,
        )
