"""Trust tiers: what an account has proven about itself, from 0 (nothing) to 5 (verified and established).

Risky actions (webhooks, integrations, URL imports, payouts, invites) can require a tier. An attacker who signs
up with a throwaway inbox stays at tier 1 however many accounts they make.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .rulepack import Rulepack


@dataclass(frozen=True)
class Account:
    email: str = ""
    email_verified: bool = False
    phone_verified: bool = False
    identity_verified: bool = False
    payment_verified: bool = False
    age_days: float = 0
    approved: bool = False


def email_domain(email: str) -> str:
    return email.rsplit("@", 1)[-1].strip().lower() if "@" in email else ""


def is_disposable(email: str, rp: Rulepack) -> bool:
    domain = email_domain(email)
    if not domain:
        return False
    return any(domain == d or domain.endswith("." + d) for d in rp.disposable_email_domains)


def trust_tier(account: Optional[Account], rp: Rulepack) -> int:
    if account is None:
        return 0
    if account.approved:
        tier = 4
    elif is_disposable(account.email, rp):
        return 1
    elif account.identity_verified or account.payment_verified:
        tier = 4
    else:
        contacts = int(account.email_verified) + int(account.phone_verified)
        return 1 + min(contacts, 2)
    return 5 if account.age_days >= 30 else tier
