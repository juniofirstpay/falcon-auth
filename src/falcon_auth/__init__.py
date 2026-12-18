"""falcon-auth — every post-transport trust decision a Falcon service makes.

Four parts, one question: **may this caller do this?**

    eastwest/      is this peer service who its certificate says, and does it hold this capability
    identity/      who is this user
    assurance/     how strongly, and how recently, did they authenticate
    entitlement/   what class of thing may this principal do

Three modules sit above the parts because they are the shared vocabulary the package exists
to unify — none of them ever moves inside a part:

    planes.py          the five planes (C-060) and the methods each holds
    principal.py       one principal model, both planes
    trustcontext.py    ONE call to auth, read by both assurance and entitlement

**The boundary this package keeps.** The east-west, identity and assurance parts may
*establish* who a caller is and how strongly. They may never *decide* permission — only
`entitlement/` decides. A guard test asserts the import direction, because packaging is no
longer holding that line.

**Out of scope, permanently.** Ownership ("is this *their* object") and domain ("does the
object's state permit it") stay with the owning service: only it holds the data, and any answer
computed elsewhere is stale by the time it is used.

**Framework-agnostic cores.** Nothing outside `adapters/` imports Falcon. Every core is driven
by plain values — a token string, two reference strings, a raw ASGI scope — so each is
exercisable without a web framework.

**No transport, no configuration.** The package performs no HTTP of its own and reads no
settings. A consumer injects its own session getter and passes every value as an argument.
"""

from __future__ import annotations

__version__ = "0.1.0"

# The public API is re-exported here as each part lands; the submodule tree is an
# implementation detail, except `adapters`, which consumers import directly for the
# Falcon integration.
#
# Landed: eastwest (A1) · identity (A2) · trustcontext + errors (A4a) · assurance (B1)
#         · principal + entitlement (A3) · planes (A4).
#         routing (A4) lives under `adapters`, with the rest of the Falcon-facing surface,
#         so a bare `import falcon_auth` still does not pull Falcon in.
# The plane vocabulary. The bare constants (USER, SERVICE, CALLBACK, PUBLIC) are NOT
# re-exported at top level: `from falcon_auth import SERVICE` reads ambiguously at a call site
# and collides with names a consumer is likely to have of its own. Import the module and say
# `planes.SERVICE`, which says which vocabulary the value belongs to.
from . import planes
from .planes import (
    EAST_WEST_KINDS,
    METHODS_BY_PLANE,
    PLANE_BY_METHOD,
    PLANES,
    EastWestKind,
    Method,
    Plane,
    methods_for,
    plane_for,
)
from .eastwest import (
    KIND_CALLBACK,
    KIND_SERVICE,
    AllowList,
    MissingCapabilityError,
    ClientCertificateMissing,
    MissingClientCertError,
    MissingScopeError,
    Principal,
    SvcPlaneError,
    SvcPlaneErrorCodes,
    UnknownCNError,
    Verifier,
    build_allow_list,
    build_uvicorn_ssl_kwargs,
    peer_cn,
)
from .wire import PLAT_CODES, FalconAuthError, envelope
from .errors import (
    AuthzError,
    AuthzMisconfigured,
    AuthzUnavailable,
    CallbackSignatureInvalid,
    CallbackStale,
    CapabilityDenied,
    OnboardingIncomplete,
    SessionMiss,
    ActorTypeNotAdmitted,
    StepUpRequired,
    SubjectNotReachable,
    TokenExpired,
    TokenSuperseded,
    Unauthenticated,
    UpstreamBadResponse,
    UpstreamTimeout,
)
from .trustcontext import (
    DEVICE_TRUST_ATTESTED,
    DEVICE_TRUST_RECOGNIZED,
    DEVICE_TRUST_BOUND,
    DEVICE_TRUST_UNTRUSTED,
    SESSION_TRUST_AUTHENTICATED,
    SESSION_TRUST_ELEVATED,
    Cache,
    HttpTrustContextClient,
    NullCache,
    RedisCache,
    TrustContext,
    TrustContextCache,
    TrustContextClient,
)
from .assurance import (
    BodyHasher,
    raw_body_hash,
    HttpOperationVerifier,
    OperationBodyMismatch,
    OperationChallengeMiss,
    OperationPurposeMismatch,
    OperationVerification,
    OperationVerifier,
    verify_operation,
    check_session_elevated,
)
from .entitlement import (
    FlatnessError,
    PolicyError,
    Registry,
    UnregisteredGrant,
    check_flatness,
    check_grants_registered,
    check_peers,
    GrantRow,
    normalise_registry,
    verify_policy,
    AuthenticatedUser,
    AuthServiceResolver,
    CapabilityEnforcer,
    DEFAULT_JTI_STALENESS,
    GrantAllResolver,
    NONE,
    PROMOTIONS,
    Recheck,
    Resolver,
    build_enforcer,
    check_current_jti,
)
from .principal import Principal as UserPrincipal
from .identity import (
    DEFAULT_DECODE_OPTIONS,
    DEFAULT_LEEWAY,
    DEFAULT_MAX_TOKEN_LIFETIME,
    REQUIRED_CLAIMS,
    InvalidToken,
    JWKSStore,
    JWKSVerifier,
    JWTDecodeOptions,
)

__all__ = (
    "AllowList",
    "AuthenticatedUser",
    "AuthServiceResolver",
    "check_current_jti",
    "DEFAULT_JTI_STALENESS",
    "DEFAULT_LEEWAY",
    "DEFAULT_MAX_TOKEN_LIFETIME",
    "REQUIRED_CLAIMS",
    "TokenSuperseded",
    "AuthzError",
    "AuthzUnavailable",
    "BodyHasher",
    "raw_body_hash",
    "build_allow_list",
    "build_enforcer",
    "build_uvicorn_ssl_kwargs",
    "Cache",
    "CapabilityDenied",
    "CapabilityEnforcer",
    "check_flatness",
    "check_grants_registered",
    "check_peers",
    "check_session_elevated",
    "DEFAULT_DECODE_OPTIONS",
    "DEVICE_TRUST_ATTESTED",
    "DEVICE_TRUST_RECOGNIZED",
    "DEVICE_TRUST_BOUND",
    "DEVICE_TRUST_UNTRUSTED",
    "EAST_WEST_KINDS",
    "EastWestKind",
    "FlatnessError",
    "GrantAllResolver",
    "HttpOperationVerifier",
    "HttpTrustContextClient",
    "InvalidToken",
    "JWKSStore",
    "JWKSVerifier",
    "JWTDecodeOptions",
    "KIND_CALLBACK",
    "KIND_SERVICE",
    "Method",
    "METHODS_BY_PLANE",
    "methods_for",
    "MissingCapabilityError",
    "ClientCertificateMissing",
    "MissingClientCertError",
    "MissingScopeError",
    "normalise_registry",
    "NullCache",
    "OperationBodyMismatch",
    "OperationChallengeMiss",
    "OperationPurposeMismatch",
    "OperationVerification",
    "OperationVerifier",
    "peer_cn",
    "PeerCertH11Protocol",
    "PeerCertHttpToolsProtocol",
    "Plane",
    "PLANE_BY_METHOD",
    "plane_for",
    "planes",
    "PLANES",
    "PolicyError",
    "Principal",
    "RedisCache",
    "NONE",
    "PROMOTIONS",
    "Recheck",
    "Registry",
    "Resolver",
    "SESSION_TRUST_AUTHENTICATED",
    "SESSION_TRUST_ELEVATED",
    "SessionMiss",
    "OnboardingIncomplete",
    "CallbackSignatureInvalid",
    "CallbackStale",
    "ActorTypeNotAdmitted",
    "StepUpRequired",
    "SubjectNotReachable",
    "GrantRow",
    "AuthzMisconfigured",
    "UpstreamBadResponse",
    "UpstreamTimeout",
    "TokenExpired",
    "PLAT_CODES",
    "FalconAuthError",
    "envelope",
    "SvcPlaneError",
    "SvcPlaneErrorCodes",
    "TrustContext",
    "TrustContextCache",
    "TrustContextClient",
    "Unauthenticated",
    "UnknownCNError",
    "UnregisteredGrant",
    "UserPrincipal",
    "Verifier",
    "verify_operation",
    "verify_policy",
    "__version__",
)


# ── the uvicorn protocols, resolved on access (PEP 562) ──────────────────────
#
# These two names SUBCLASS uvicorn, so importing them eagerly here would put an ASGI server on
# the import path of every consumer -- including ones that never serve HTTP. Resolving them in
# `__getattr__` keeps `falcon_auth.PeerCertH11Protocol` working while `import falcon_auth` stays server-free.
#
# The trade, stated plainly: a missing uvicorn now fails at ACCESS rather than at import. That
# is later than ideal, and it only reaches a consumer who asked for the uvicorn integration
# without installing the extra -- who gets an ImportError naming it.
_UVICORN_PROTOCOLS = ("PeerCertH11Protocol", "PeerCertHttpToolsProtocol")


def __getattr__(name: str) -> object:
    if name in _UVICORN_PROTOCOLS:
        try:
            from .eastwest import uvicorn_protocols
        except ImportError as e:  # pragma: no cover - depends on env
            raise ImportError(
                f"{name} needs uvicorn, which is an optional dependency of falcon-auth. "
                f"Install it with: pip install falcon-auth[uvicorn]"
            ) from e
        value = getattr(uvicorn_protocols, name)
        globals()[name] = value  # cache: __getattr__ runs once per name
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
