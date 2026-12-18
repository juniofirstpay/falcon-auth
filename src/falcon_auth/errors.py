"""The failures this package raises — deliberately NOT HTTP errors.

Every condition here is a COMMON one, with a platform register row (C-008, C-043), so each class
names its row (`plat_code`, :mod:`falcon_auth.wire`) and
`falcon_auth.adapters.errors.register_falcon_auth_error_handler` renders them in C-001's shape --
`{code, message, extras?}`, the same shape the host renders its own errors in -- with the
register's copy and the exception's own text as a log-only trace (C-048). It renders falcon-auth's
errors only. A host that keeps a single handler of its own maps them by the table below, or
delegates to `render_falcon_auth_error`.

This lives at the package root rather than inside `entitlement/` because `trustcontext` raises
two of them, and `SessionMiss` subclasses `CapabilityDenied` -- a relationship the docstring
below explains and which cannot be split across modules without breaking it.

Naming, recorded rather than fixed: `AuthzError` and `AuthzUnavailable` were named when this
was an authorization-only library. They are now raised by a package that also authenticates,
and `AuthzUnavailable` in particular is a trust-context lookup failure rather than anything
specific to authorization. Renaming them is a deliberate later change -- it is a public API
break for two services, and doing it inside a port would make the port unauditable.

The mapping a host is expected to apply -- statuses and codes from the platform register
(`registry/PLAT.md`):

    Unauthenticated   -> 401 PLAT0101   no token, or the authn hook never ran, or an invalid one:
                                        a floor claim missing, an over-long lifetime (C-078 §6)
    TokenExpired      -> 401 PLAT0108   ours, and expired alone: the client REFRESHES (RUL-175)
    TokenSuperseded   -> 401 PLAT0108   ours, but not the session's current token (C-078 §5).
                                        A TokenExpired
    CapabilityDenied  -> 403 PLAT0102   authenticated, lacks the capability. Do not retry. Both
                                        planes since C-055 (`PLAT0105` retired)
    SessionMiss       -> 403 PLAT0106   the session is dead/unknown -- still a DENY, see below
    StepUpRequired    -> 401 PLAT0109   entitled, but the session is not elevated. Retry AFTER a
                                        challenge (RUL-086; RFC 9470's status)
    OnboardingIncomplete -> 423 PLAT0114   signed up, not onboarded: the session holds only
                                        ONBOARDING_GRANT on a route CUSTOMER_GRANT opens. Never
                                        retried; the app goes to onboarding (RUL-187)
    CallbackSignatureInvalid -> 401 PLAT0111   a callback's HMAC missing or wrong (C-031)
    CallbackStale     -> 401 PLAT0112   a signed callback outside the replay window (C-031)
    AuthzUnavailable  -> 503 PLAT0302   auth is unavailable: refused, down, draining. Retry with
                                        backoff (C-066 §3)
    UpstreamTimeout   -> 504 PLAT0303   auth timed out AFTER the request was sent -- an unknown
                                        outcome (C-066 §3, C-050 §4). An AuthzUnavailable
    UpstreamBadResponse -> 502 PLAT0304 auth answered something unusable: a 3xx (C-064), a feed
                                        failing validation, an unmapped status. An AuthzUnavailable
    AuthzMisconfigured -> 500 PLAT0301  auth refused THIS SERVICE (403: our certificate lacks the
                                        capability) -- ours to fix, never a user denial (C-066 §4)

and, from the plane middleware, a wrong-plane credential -> 404 PLAT0006, the router miss
(RUL-158) -- raised as Falcon's own `HTTPRouteNotFound`, so the host's router-miss handler renders it.

**`SessionMiss` is a denial, not an outage, and the distinction is load-bearing.** §5: *"a dead or
unknown session is a deny, not an error. An unreachable auth service is an error."* Reporting a
logged-out session as `503` tells the client to retry a request that will never succeed; reporting a
genuine outage as `403` tells it to give up on one that would. It subclasses `CapabilityDenied` so a
host that does not care gets the right status for free, and one that does can still tell them apart.

**`StepUpRequired` is `401 PLAT0109`** (issue #1 A16, settled). An earlier version of this
docstring said the code did not exist and argued for 403. It exists: allocated 2026-09-24 by
RUL-086, at 401, matching RFC 9470's step-up challenge. The concern behind the 403 argument still
applies to clients: many treat a bare 401 as "refresh the token and retry", which can never resolve
here because the token is valid and what is missing is a FACTOR. So a client must branch on the
CODE, not the status -- `PLAT0109` means "raise a challenge", `PLAT0101` means "sign in". This class
deliberately does not subclass `CapabilityDenied`, so a host maps it explicitly, and `required` /
`present` ride in `extras` for the client to branch on.

**A `403` from the auth service is `AuthzMisconfigured` (`500 PLAT0301`), never a denial.** It means
*our* client certificate lacks the `trust:read` scope -- a deployment fault (C-066 §4). Surfacing it
as a user denial would turn a misconfigured rollout into "every user suddenly lacks permissions",
which is the wrong page to be woken up to.
"""
from typing import Any, ClassVar

from .wire import FalconAuthError

__all__ = (
    "AuthzError",
    "AuthzMisconfigured",
    "AuthzUnavailable",
    "CallbackSignatureInvalid",
    "CallbackStale",
    "CapabilityDenied",
    "OnboardingIncomplete",
    "SessionMiss",
    "ActorTypeNotAdmitted",
    "StepUpRequired",
    "SubjectNotReachable",
    "TokenExpired",
    "TokenSuperseded",
    "Unauthenticated",
    "UpstreamBadResponse",
    "UpstreamTimeout",
)


class AuthzError(FalconAuthError):
    """Base of the user-plane and assurance failures this package raises.

    Each subclass names its platform register row (:attr:`plat_code`, C-008), so
    :func:`falcon_auth.adapters.errors.register_falcon_auth_error_handler` renders every one of them
    in C-001's shape. ``description`` is the operator's text: the log-only ``trace`` (C-048 §2),
    never the customer ``message``.
    """

    plat_code: ClassVar[str] = "PLAT0301"

    def __init__(self, description: str | None = None, **extras: Any) -> None:
        self.description = description or self.__class__.__doc__ or self.__class__.__name__
        self.extras = extras
        super().__init__(self.description)

    def trace(self) -> str:
        return self.description


class Unauthenticated(AuthzError):
    """No verified principal on the request."""

    plat_code: ClassVar[str] = "PLAT0101"


class TokenExpired(Unauthenticated):
    """The token is well-formed and signed, but past ``exp``.

    Its own row because the client's recovery differs: ``PLAT0108`` means **refresh** the token
    and retry; ``PLAT0101`` means sign in again (RUL-072: resource services verify locally, so
    they are the ones who can tell). A subclass, so a host catching ``Unauthenticated`` still
    catches it.
    """

    plat_code: ClassVar[str] = "PLAT0108"


class TokenSuperseded(TokenExpired):
    """The token verifies, but is not the session's CURRENT token: its ``jti`` is not the trust
    context's ``current_jti`` -- a refresh has superseded it (C-078 §5).

    ``401 PLAT0108``, the same row as expiry, by C-078 §6: the client refreshes, or retries with
    the token it already holds (a request racing its own refresh). ⛔ Not ``PLAT0101``, which
    logs the user out. A subclass of :class:`TokenExpired`, so a host mapping that already maps
    this; its own class so a log line and a test can tell the two apart.
    """

    plat_code: ClassVar[str] = "PLAT0108"


class CapabilityDenied(AuthzError):
    """The principal does not hold an entitlement granting this capability."""

    plat_code: ClassVar[str] = "PLAT0102"

    def __init__(
        self, description: str | None = None, *, capability: str | None = None, **extras: Any
    ) -> None:
        self.capability = capability
        if capability is not None:
            extras.setdefault("capability", capability)
        super().__init__(description, **extras)

    def wire_extras(self) -> dict[str, Any]:
        # C-055: the missing capability rides `extras.capability`, on both planes.
        return {"capability": self.capability} if self.capability is not None else {}


class SessionMiss(CapabilityDenied):
    """The session is dead, unknown, or not owned by the asserted subject."""

    plat_code: ClassVar[str] = "PLAT0106"

    def wire_extras(self) -> dict[str, Any]:
        # A dead session is not about a capability; naming one would mislead the client.
        return {}


class ActorTypeNotAdmitted(AuthzError):
    """The caller's actor type -- or, for an operator on a customer route, its session kind -- is
    not one this route admits (C-052 §6, C-053 §9).

    Answered as the route not-found, ``404 PLAT0006``, so it never reveals that the route exists
    (RUL-158). :func:`falcon_auth.adapters.hooks.require` raises Falcon's own
    ``HTTPRouteNotFound`` for it, so the host's router-miss handler renders it, byte-identical.
    """

    plat_code: ClassVar[str] = "PLAT0006"


class OnboardingIncomplete(AuthzError):
    """The caller signed up but has not onboarded (RUL-187): the session holds only
    ``ONBOARDING_GRANT``, on a user-plane route that ``CUSTOMER_GRANT`` opens.

    ``423 PLAT0114``, so the app can branch to onboarding:

        ⛔ not 404 PLAT0006   the actor type (CUSTOMER) IS admitted; RUL-158's 404 hides a route
                             from the wrong actor type, not the right one
        ⛔ not 403 PLAT0102   a denial tells the app nothing it can do; this tells it where to go

    Deterministic (C-050): never retried. Deliberately not a ``CapabilityDenied`` -- a host
    mapping that alone would render the wrong answer.
    """

    plat_code: ClassVar[str] = "PLAT0114"


class SubjectNotReachable(AuthzError):
    """A ``Subject-Ref`` this caller may not act on (C-053).

    ONE answer, ``404 PLAT0008``, byte-identical, whatever the cause -- an unknown subject, one
    without a live delegation (H4), a shadow session's missing or wrong header (H2), a header on an
    OPERATOR-only route (RUL-177) -- so the response never reveals whether a subject exists or who
    is delegated to whom. The cause is the log's, in ``trace``.

    ``cause`` is for the caller's own decisions (``require(recheck=)``, falcon-auth#51): a plain
    attribute, never in ``extras`` and never on the wire.
    """

    plat_code: ClassVar[str] = "PLAT0008"

    def __init__(
        self, description: str | None = None, *, cause: str | None = None, **extras: Any
    ) -> None:
        self.cause = cause
        super().__init__(description, **extras)


class CallbackSignatureInvalid(Unauthenticated):
    """A callback's signature is missing, malformed or wrong (C-031).

    A subclass of :class:`Unauthenticated`, so a host catching that still catches it; its own
    row because the register gives callbacks one (``PLAT0111``). The source and the cause are
    the log's, in ``trace`` -- the wire says nothing a forger could tune against.
    """

    plat_code: ClassVar[str] = "PLAT0111"


class CallbackStale(Unauthenticated):
    """A correctly signed callback whose timestamp is outside the replay window (C-031)."""

    plat_code: ClassVar[str] = "PLAT0112"


class AuthzUnavailable(AuthzError):
    """Authorization state could not be established because auth is unavailable -- refused,
    down, draining (C-066 §3: ``503 PLAT0302`` with ``Retry-After``).

    The two subclasses below say more precisely WHAT happened; both are still "auth could not
    give a usable answer", so a host catching this catches them, and the resolver's C-017 path
    (last-good for a routine operation) treats them alike.
    """

    plat_code: ClassVar[str] = "PLAT0302"


class UpstreamTimeout(AuthzUnavailable):
    """Auth timed out after the request was sent: the outcome is UNKNOWN (C-066 §3, C-050 §4).

    ``504 PLAT0303``. For a read the difference is only honesty; for the operation verify --
    which consumes a step-up challenge -- it matters: the challenge may have been spent.
    """

    plat_code: ClassVar[str] = "PLAT0303"


class UpstreamBadResponse(AuthzUnavailable):
    """Auth answered, with something unusable: a ``3xx`` (C-064 §2), a body that is not the
    expected shape, or a status this package does not map (C-066 §3). ``502 PLAT0304``."""

    plat_code: ClassVar[str] = "PLAT0304"


class AuthzMisconfigured(AuthzError):
    """Auth refused THIS SERVICE -- a ``403``: our certificate lacks the capability the call
    needs (``trust:read``, ``step_up:verify``). C-066 §4: a refusal of the caller itself is a
    misconfiguration, ``500 PLAT0301``.

    ⛔ Not an ``AuthzUnavailable``: auth is reachable, and serving a routine operation from the
    last-good copy would hide a broken deployment until the copy expired. ⛔ Never a user
    denial either -- that would read as "every user lost their permissions" in a bad rollout.
    """

    plat_code: ClassVar[str] = "PLAT0301"


class StepUpRequired(AuthzError):
    """The session is live and authenticated, but not elevated to the tier this route needs.

    Deliberately NOT a subclass of `CapabilityDenied`, and the contrast with `SessionMiss`
    is the point. A host that maps `CapabilityDenied` alone renders "you do not have access
    to this" -- which is wrong here and actively unhelpful: the caller may hold every
    entitlement the route asks for, and the only thing missing is a recent enough proof of
    who they are. C-033 keeps the five checks answering separately for exactly this reason,
    with assurance answering "a challenge, not a denial".

    So a host must map this one explicitly. That is the cost, and it buys a response that
    tells the client what to do next rather than that it may not.

    `required` and `present` travel on the error so the response body can carry them: the
    client needs to know which challenge to raise, not merely that it was refused.
    """

    def __init__(
        self,
        description: str | None = None,
        *,
        required: int,
        present: int | None = None,
        **extras: Any,
    ) -> None:
        self.required = required
        self.present = present
        extras.setdefault("required_session_trust_level", required)
        if present is not None:
            extras.setdefault("session_trust_level", present)
        super().__init__(description, **extras)

    plat_code: ClassVar[str] = "PLAT0109"

    def wire_extras(self) -> dict[str, Any]:
        # Which challenge to raise -- the client needs it, and it reveals nothing it lacks.
        return {
            k: self.extras[k]
            for k in ("required_session_trust_level", "session_trust_level")
            if k in self.extras
        }
