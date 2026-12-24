// Trust tiers: what an account has proven about itself, from 0 (nothing) to 5 (verified and established).
//
// Risky actions (webhooks, integrations, URL imports, payouts, invites) can require a tier. An attacker who signs up
// with a throwaway inbox stays at tier 1 however many accounts they make.
import { afterLast, strip } from "./py.js";

const FIELDS = {
  email: "", email_verified: false, phone_verified: false, identity_verified: false, payment_verified: false,
  age_days: 0, approved: false };

/** What the app knows about who is signed in. A plain object with the same fields works wherever one of these does. */
export class Account {
  constructor(fields = {}) {
    for (const key of Object.keys(fields)) {
      if (!Object.hasOwn(FIELDS, key)) throw new TypeError(`Account got an unexpected field ${key}`);
    }
    for (const [key, value] of Object.entries(FIELDS)) this[key] = fields[key] ?? value;
  }
}

export function emailDomain(email) { return email.includes("@") ? strip(afterLast(email, "@")).toLowerCase() : ""; }

/** Whether the pack lists the address's domain, or one above it, as a disposable inbox. */
export function isDisposable(email, rulepack) {
  const domain = emailDomain(email);
  if (!domain) return false;
  for (let name = domain; ; name = name.slice(name.indexOf(".") + 1)) {
    if (rulepack.disposable_email_domains.has(name)) return true;
    if (!name.includes(".")) return false;
  }
}

export function trustTier(account, rulepack) {
  if (account === null || account === undefined) return 0;
  const about = account instanceof Account ? account : new Account(account);
  const tier = 4;
  if (!about.approved) {
    if (isDisposable(about.email, rulepack)) return 1;
    if (!about.identity_verified && !about.payment_verified) {
      return 1 + Number(Boolean(about.email_verified)) + Number(Boolean(about.phone_verified));
    }
  }
  return about.age_days >= 30 ? 5 : tier;
}
