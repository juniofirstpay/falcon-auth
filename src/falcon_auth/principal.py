"""The resolved user-plane caller: who they are, what they hold, and how strongly they
authenticated.

One object carries all three because they arrive together from one trust-context lookup, and
because separating them would let a route read entitlements while forgetting assurance -- the
collapse C-033's five-check split exists to prevent. What a route may *do* with each stays
separate: entitlements gate the capability (layer 3), and the trust fields are layer 2, read
by the step-up gate.

Deliberately frozen. A hook resolves this once per request and puts it on the request context;
a handler reads it. Nothing downstream should be able to grant itself an entitlement by
assignment.

NOT the east-west principal. `eastwest.Principal` is a cert-bound service identity --
`cn`, `kind`, `source`, `scopes` -- and shares no field with this one. Both being called
"Principal" in one process is what made them look like one model to be merged; they are two
different things that happen to share a name, and folding them into a single class would make
it entirely nullable on whichever plane you were not on. Whether they get a common base, a
Protocol, or stay separate is A4's question, and it is open.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from .trustcontext import SESSION_TRUST_ELEVATED

__all__ = ("ContextSource", "Principal")

#: Where a principal's trust context came from: a fetch, the routine copy, or the last-good copy
#: served while auth was down (falcon-auth#51).
ContextSource = Literal["fresh", "copy", "last_good"]


@dataclass(frozen=True)
class Principal:
    """The caller's authorization context for one request.

    `user_ref` is the subject in the *identity provider's* terms. A service that keeps its own
    subject aggregate resolves this to a local id (layer 1); one that stores the ref it is
    given uses it directly.

    The trust fields are `None` for a principal with no session -- an api-key service account
    -- which is why any assurance rule must treat `None` as "unknown", never as
    "untrusted-but-present".
    """

    user_ref: str
    entitlements: list[str] = field(default_factory=list)
    session_ref: str | None = None
    #: The trust levels as auth reported them. ⚠ On a ROUTINE operation while auth is
    #: unreachable, the resolver serves what is in the cache (C-017, RUL-212), and these come
    #: from it -- not live, beyond an elapsed elevation being collapsed. falcon-auth's own assurance checks
    #: (``require_elevated``, the operation verify) always read auth live and refuse when it is
    #: down; a HOST check reading these fields owns its own conformance to RUL-072 / C-066 §2.
    session_trust_level: int | None = None
    device_trust_level: int | None = None
    trust_elevated_until: str | None = None
    #: Who the caller is (C-052), from the feed -- ⛔ never inferred from grants. ``None`` only for
    #: a principal built without a feed (the dev-only ``GrantAllResolver``).
    actor_type: str | None = None
    #: The operator's kind (``AGENT`` · ``ADMIN`` · ``EXTERNAL``), iff ``actor_type`` is OPERATOR.
    actor_kind: str | None = None
    #: ``NORMAL`` or ``SHADOW`` (C-053 §8).
    session_kind: str | None = None
    #: Subject-bound grants (C-053 §2), as the feed carries them. Never mixed into ``entitlements``.
    delegations: tuple[Any, ...] = ()
    #: Set by ``require`` once the route is opened. The subject this request acts on (C-053 H3,
    #: H6), or ``None`` when the caller acts on their own records.
    subject_ref: str | None = None
    #: The grant that opened the route -- first match (RUL-076), for the audit line (C-032, H7).
    opened_by: str | None = None
    #: The delegation ``ref`` when a subject grant opened it (H7).
    opened_by_delegation: str | None = None
    #: Where the trust context came from. ``AuthServiceResolver`` sets both this and the age; a
    #: principal built any other way reads as ``"fresh"`` and is never re-checked (falcon-auth#51).
    #: Not part of equality: two principals differing only here are the same caller.
    context_source: ContextSource = field(default="fresh", compare=False)
    #: The context's age in seconds: ``0.0`` fresh, the copy's real age, ``inf`` if unknown.
    context_age_s: float = field(default=0.0, compare=False)
    #: The fraud blocks auth reports on this session (falcon-auth#54): ``USER``, ``DEVICE``, both, or
    #: ``()`` for none. ⛔ ``None`` is not "no block": the feed carried no ``blocks``, or there was no
    #: feed (``GrantAllResolver``). falcon-auth refuses nothing on it; which operations a block stops
    #: is the service's decision, and so is refusing on ``None``. A service that refuses payments on
    #: it declares them ``consequential=True``: a routine copy can predate the block (C-079 §6). The
    #: customer is never told that a block exists.
    blocks: tuple[str, ...] | None = None

    def holds(self, entitlement: str) -> bool:
        return entitlement in self.entitlements

    @property
    def is_elevated(self) -> bool:
        """Whether the session is currently ELEVATED.

        Reads a value that has already been expiry-projected -- by auth on a fresh read, by
        `TrustContext.project` on a cached one -- so this never needs a clock of its own.

        An elevated *window* authorizes sensitive reads only. A mutation needs a
        per-operation challenge, and no amount of elevation substitutes for one: a window
        authorizes a period rather than an act, so one step-up would otherwise authorize
        every write until it expired.
        """
        return self.session_trust_level == SESSION_TRUST_ELEVATED
