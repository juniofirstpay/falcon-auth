"""Which refusals `require(..., recheck=)` may re-read fresh before answering (falcon-auth#51).

A routine read may be served a cached trust context (C-079 §6). The copy can only be wrong in
one direction that hurts a customer: it may lack a grant auth added since it was taken. Before a
refusal that such a grant would have turned into a pass, the hook re-reads once, fresh.

A **closed** set: the library decides which denials qualify, because a refusal that a fresh read
could never change (an unknown actor type, a shadow session's wrong header) must never cost a call
to auth. A route opts in per denial, and `NONE` (the default) is v0.10.0's behaviour exactly.
"""

from __future__ import annotations

import enum

__all__ = ("Recheck", "NONE", "PROMOTIONS")


class Recheck(enum.Enum):
    """A denial a route re-checks against a fresh read. Matched by exact class."""

    #: ``OnboardingIncomplete`` (RUL-187): the copy holds only ``ONBOARDING_GRANT``.
    ONBOARDING_INCOMPLETE = "onboarding_incomplete"
    #: ``SubjectNotReachable`` caused by a missing live delegation (C-053 H4) -- not the shadow or
    #: operator-only causes, which a fresh read cannot change.
    NO_LIVE_DELEGATION = "no_live_delegation"
    #: ``CapabilityDenied``. Selectable, but not in ``PROMOTIONS``: a plain denial is not
    #: usually a grant added since the copy.
    CAPABILITY_DENIED = "capability_denied"


#: Re-check nothing. The default.
NONE: frozenset[Recheck] = frozenset()

#: The denials a newly granted promotion turns into a pass: onboarding finished, a delegation added.
PROMOTIONS: frozenset[Recheck] = frozenset(
    {Recheck.ONBOARDING_INCOMPLETE, Recheck.NO_LIVE_DELEGATION}
)
