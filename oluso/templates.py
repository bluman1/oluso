"""Starter policies for each kind of business: python -m oluso init --template store > policy.json

Each template starts in shadow mode. Change the paths to your own, replay your logs (python -m oluso.replay), and
move to enforce one route at a time once the numbers look right. The thresholds come from public write-ups of each
kind of abuse, not from your traffic, so expect to tune them.
"""
from __future__ import annotations

import copy
from typing import Callable, Dict, List, Tuple


def _limit(name: str, by: str, max_: int, window: int, description: str, **extra) -> dict:
    return dict({"name": name, "by": by, "max": max_, "window": window}, **extra, description=description)


# Pieces every template shares

GLOBAL_LIMITS = [
    _limit("not-found-spray", "ip", 20, 600, "One address asking for many pages that don't exist: a scanner.",
           outcome="not_found", verdict="challenge", flag_ttl=3600),
    _limit("client-not-found-spread", "fingerprint_ips", 30, 3600,
           "One client setup missing pages from many addresses, nearly every time: a scanner on rotating proxies.",
           outcome="not_found", verdict="challenge", min_failure_ratio=0.3),
    # Pages alone: 120 a minute. Images, scripts, and other page assets alone: 600. A page with 40 of them counts 9, so
    # an address can open 13 such pages a minute.
    _limit("ip-rate", "ip", 120, 60, "Requests per minute from one address, with five images, scripts, or other page "
           "assets counting as one. Passable, because a carrier or office address carries many people.",
           verdict="challenge", passable=True, assets_as_one=5),
    _limit("many-tools", "ip", 4, 3600, "Several different clients missing pages from one address: one machine "
           "running several tools.", distinct="fingerprint", outcome="not_found", verdict="challenge",
           flag_ttl=86400),
    _limit("server-error-spray", "ip", 10, 600, "One address causing server errors over and over: someone "
           "probing for a weak spot.", outcome="error", verdict="challenge", min_failure_ratio=0.5),
    _limit("session-clone", "session_clients", 1, 3600, "A signed-in session used by two different programs, "
           "such as a cookie copied from a browser into a script.", verdict="challenge"),
]

DEFAULT_ACTION = {
    "description": "Every route no other action covers.",
    "challenge_at": 60, "block_at": 100,
    "limits": [_limit("not-found-surge", "all", 60, 600, "The whole site answering not found far more than usual.",
                      outcome="not_found", verdict="challenge", min_failure_ratio=0.5)],
}

DECOY = {"name": "decoy", "path_prefix": "/admin-backup/", "decoy": True,
         "description": "A path no real user visits. Link it from nowhere; anyone who asks for it is scanning."}


def _route(name: str, path: str, action: str, description: str, methods=("POST",), **extra) -> dict:
    route = {"name": name, "path_prefix": path, "action": action}
    if methods:
        route["methods"] = list(methods)
    route.update(extra)
    route["description"] = description
    return route


def _part(routes=(), actions=None, keys=None, outcomes=None, global_limits=()) -> dict:
    part = {"routes": list(routes), "actions": dict(actions or {}), "keys": dict(keys or {}),
            "outcomes": dict(outcomes or {})}
    if global_limits:
        part["global_limits"] = list(global_limits)
    return part


def merge_limits(limits, added) -> List[dict]:
    """limits, with each of added at the end, or in place of the limit that has its name."""
    merged = {limit["name"]: limit for limit in limits}
    merged.update((limit["name"], limit) for limit in added)
    return list(merged.values())


# Accounts

def sign_in(path: str = "/login") -> dict:
    return _part([_route("sign-in", path, "login", "Where your sign-in form posts. Change the path to yours.")], {
        "login": {
            "description": "Sign-in. Report failure in the response status (401) or with the outcome header when "
                           "your form re-renders with 200.",
            "challenge_at": 50, "block_at": 90, "weights": {"unread_input": 90},
            "limits": [
                _limit("login-ip-failures", "ip", 10, 900, "Failed sign-ins from one address.", outcome="failure",
                       verdict="challenge"),
                _limit("login-ip-burst", "ip", 30, 300, "Sign-in attempts from one address, failed or not.",
                       verdict="challenge", flag_ttl=3600, passable=True),
                # The burst limit lets a script's first 30 tries through. A person needs about 3 seconds to retype a
                # password. Ten seconds and no flag, because a busy office trips the address limit by chance. The pace
                # says nothing about a program on a machine route, which can't solve a puzzle either, so these two
                # leave it to the other limits.
                _limit("login-ip-pace", "ip", 5, 10, "Requests to sign in from one address within ten seconds: a "
                       "script, or many people at once. Every POST under the sign-in path counts, so raise max if a "
                       "sign-in takes several. Passable, and it sets no flag, because an office can trip it.",
                       verdict="challenge", passable=True, people_only=True),
                # A session belongs to one browser, so this one can flag. Four leaves room for two tries with the
                # button pressed twice. A script renews the flag with every try, so 10 minutes holds it as well as an
                # hour does. A person passes it with a puzzle for every 30 requests, and five page assets are one of
                # those: three pages with 40 new images each, or more once the browser has them.
                _limit("login-session-pace", "session", 4, 10, "Requests to sign in from one session within ten "
                       "seconds, faster than a person retypes a password. Every POST under the sign-in path counts, "
                       "so raise max if a sign-in takes several.", verdict="challenge", flag_ttl=600, passable=True,
                       people_only=True),
                _limit("login-accounts-per-ip", "ip", 10, 3600, "One address failing on many different accounts, "
                       "nearly every account it tries: credential stuffing.", distinct="target", outcome="failure",
                       verdict="challenge", flag_ttl=3600, min_failure_ratio=0.8),
                _limit("login-client-spread", "fingerprint_ips", 10, 3600, "One client setup failing from many "
                       "addresses, nearly every time: a password spray over proxies.", outcome="failure",
                       verdict="block", flag_ttl=3600, min_failure_ratio=0.8),
                _limit("login-account-spread", "target_ips", 5, 3600, "One account failing from many addresses.",
                       outcome="failure", verdict="challenge"),
                _limit("login-account-day", "target", 20, 86400, "One account failing all day.",
                       outcome="failure", verdict="challenge"),
                _limit("login-surge", "all", 30, 600, "The whole sign-in form failing far more than usual.",
                       outcome="failure", verdict="challenge", min_failure_ratio=0.7),
            ],
        }})


# How the path of a sign-in form often ends, in whatever folder.
SIGN_IN_WORDS = ["login", "log-in", "log_in", "logon", "signin", "sign-in", "sign_in"]
SIGN_IN_ENDS = SIGN_IN_WORDS + ["login_check", "wp-login.php", "callback/credentials"]
# Words that name other things too (a push token, a chat session), so they count only as the whole path or right under
# a folder where they mean signing in. Pages also post to these paths to restore a session or refresh a token, answered
# with a 401 for every signed-out visitor, so the request has to carry a password as well. Joomla's whole admin area
# posts to administrator/index.php, uploads too.
SHARED_ENDS = [
    "/auth", "api/auth", "/session", "api/session", "/sessions", "api/sessions", "auth/sessions",
    "/token", "api/token", "auth/token", "oauth/token", "oauth2/token", "connect/token", "openid-connect/token",
    "administrator/index.php",
]
# These mean signing in and little else, but a step of it can come without a password. Some frameworks run
# /account/login for /account/login/1 too, and others keep the step that takes the password there, as in
# /sign-in/email. When Oluso can't read the body, there's no telling the step, so it counts as the one that does.
STEP_ENDS = [
    "/authenticate", "api/authenticate", "auth/authenticate", "user/authenticate", "users/authenticate", "auth/local",
] + [f"{word}/*" for word in SIGN_IN_WORDS]
SESSION_ENDS = SHARED_ENDS + STEP_ENDS
PASSWORD_FIELDS = ["password", "passwd", "pwd", "pass"]
# For a post to one of SHARED_ENDS whose body Oluso can't read, so it can't tell a password being guessed from an app
# that saves a big session. An app that saves or refreshes one gets a yes, so three of the limits count refusals. None
# sets a flag, so nothing else at the address is stopped. No pass lifts one, because a puzzle would buy a script 30 more
# guesses.
# Some apps answer a wrong password with a 200 or a redirect, so unread-session-ip-rate counts every post. Big saves
# have to fit under it: a page that saves every 5 seconds sends 180 in 15 minutes, three people's at one address send
# 540, and 15 people's that save every 30 seconds send 450. ip-rate alone lets a script send 1,800.
# unread-session-client-spread compares requests, where login-client-spread compares addresses: when an app's tokens run
# out between saves, every address has a refusal, and then a save. Its window is shorter as well. A site that signs
# everybody out at once has all of its big saves refused for a while, and 15 minutes later they go through again.
UNREAD_SESSION = {"unread_session": {
    "description": "Posts to a session or token path with a body Oluso can't read, so a password in it can't be seen.",
    "limits": [
        _limit("unread-session-ip-failures", "ip", 10, 900, "Posts refused at session and token paths, from one "
               "address, with a body Oluso can't read: someone guessing passwords and hiding them.",
               outcome="failure", verdict="challenge"),
        _limit("unread-session-ip-rate", "ip", 600, 900, "Posts to session and token paths from one address with a "
               "body Oluso can't read, refused or not. Raise max if many people behind one address save big sessions.",
               verdict="challenge"),
        _limit("unread-session-client-spread", "fingerprint", 10, 900, "One client setup refused at session and token "
               "paths from many addresses, nearly every time, with bodies Oluso can't read: a password spray over "
               "proxies.", distinct="ip", min_distinct=10, outcome="failure", verdict="challenge",
               min_failure_ratio=0.8),
        _limit("unread-session-surge", "all", 30, 600, "Posts with a body Oluso can't read, refused at session and "
               "token paths far more than usual, from any address.", outcome="failure", verdict="challenge",
               min_failure_ratio=0.7),
    ],
}}


def guessed_sign_in(path: str = "", kind: str = "human") -> List[dict]:
    """Routes for sign-in forms nobody has named yet. Every route that names its path comes before them, except one
    that names no more of it than path does. A policy that has the ones for the whole site needs UNREAD_SESSION too.
    Under path, an unread post to one of SHARED_ENDS stays on the route that takes the rest of path, with that route's
    limits."""
    under = {"path_prefix": path or "/"}
    prefix = "api-" if path else ""
    where = f"under {path}, ahead of the route that takes the rest of it" if path else "in any folder"
    extra = {"kind": kind} if kind != "human" else {}
    routes = [
        {"name": f"{prefix}sign-in-guess", **under, "path_ends": list(SIGN_IN_ENDS), "action": "login",
         "methods": ["POST"], **extra,
         "description": f"Sign-in forms Oluso knows by how their path ends, {where}, with or without an extension such "
                        "as .php. Once sign-in has your path, delete this route, or keep only the endings your app "
                        "uses."},
        {"name": f"{prefix}session-guess", **under, "path_ends": list(SESSION_ENDS),
         "fields": list(PASSWORD_FIELDS), "action": "login", "methods": ["POST"], **extra,
         "description": f"Sign-ins at paths that end in a word with other uses too, {where}, or that go on after a "
                        "word for signing in. Only a request that carries a password counts, so restoring a session or "
                        "refreshing a token doesn't."},
        {"name": f"{prefix}unread-sign-in-guess", **under, "path_ends": list(STEP_ENDS), "unread": True,
         "action": "login", "methods": ["POST"], **extra,
         "description": f"Posts {where} to the paths of session-guess that mean signing in and little else, with a "
                        "body Oluso can't read. It could hold a password, so it counts as a sign-in. Delete this route "
                        f"when you delete {prefix}session-guess."}]
    if not path:
        routes.append(
            {"name": "unread-guess", **under, "path_ends": list(SHARED_ENDS), "unread": True,
             "action": "unread_session", "methods": ["POST"],
             "description": "Posts to the other paths of session-guess with a body Oluso can't read, so it can't tell "
                            "whether there's a password in it. Delete this route when you delete session-guess."})
    return routes


def password_reset(path: str = "/password-reset") -> dict:
    return _part([_route("password-reset", path, "reset", "Where a reset request posts.")], {
        "reset": {
            "description": "Password reset requests, which send an email or a text.",
            "challenge_at": 50, "block_at": 90, "weights": {"unread_input": 90},
            "limits": [
                _limit("reset-ip", "ip", 5, 3600, "Reset requests from one address.", verdict="challenge"),
                _limit("reset-account", "target", 3, 3600, "Reset requests for one account.", verdict="challenge"),
                _limit("reset-surge", "all", 30, 3600, "Reset requests far above the usual rate.",
                       verdict="challenge", surge_factor=5, baseline_windows=168),
            ],
        }})


def sign_up(path: str = "/signup", verified: bool = False, verify_path: str = "/verify-email") -> dict:
    limits = [
        _limit("signup-ip", "ip", 5, 3600, "Sign-ups from one address.", verdict="challenge"),
        _limit("signup-surge", "all", 30, 3600, "Sign-ups far above the usual rate.", verdict="challenge",
               surge_factor=5, baseline_windows=168),
    ]
    outcomes = {}
    routes = [_route("sign-up", path, "signup", "Where your sign-up form posts.")]
    actions = {}
    if verified:
        limits.append(_limit(
            "signup-unverified", "ip", 3, 86400, "Sign-ups from one address whose email was never verified: "
            "accounts made to farm free trials or credits. A link opened on another device confirms nothing, so "
            "keep max above 1.", verdict="challenge", confirmed_by="email_verified"))
        outcomes["email_verified"] = "success"
        routes.append(_route("verify-email", verify_path, "verify_email", "The link in your verification "
                             "email. Report email_verified when it works.", methods=("GET",)))
        actions["verify_email"] = {"description": "Opening a verification link.", "limits": []}
    actions["signup"] = {
        "description": "Account creation. Fields that would make the new account an admin are refused.",
        "challenge_at": 50, "block_at": 90, "weights": {"unread_input": 90},
        "forbidden_fields": ["is_admin", "is_staff", "is_superuser", "role", "permissions"],
        "limits": limits,
    }
    return _part(routes, actions, outcomes=outcomes)


def codes(send: str = "/codes/send", verify: str = "/codes/verify") -> dict:
    """One-time codes sent by text message, which the business pays for per message."""
    return _part([
        _route("send-code", send, "send_code", "Where your app asks for a sign-in or verification code."),
        _route("verify-code", verify, "verify_code", "Where the code is entered."),
    ], {
        "send_code": {
            "description": "Sending a code by text. Name the phone number's body field in KEY_FIELDS (phone), "
                           "and list the destinations you serve in key_values, as in {\"phone_prefix\": [\"44\", "
                           "\"33\"]}, so texts to anywhere else are refused. 1 covers every country that shares "
                           "the +1 code; list area codes such as 1212 to serve only some of them.",
            "limits": [
                _limit("code-ip", "ip", 5, 3600, "Codes requested from one address.", verdict="challenge"),
                _limit("code-number", "phone", 5, 3600, "Codes sent to one number: someone flooding one person's "
                       "phone.", verdict="challenge"),
                _limit("code-numbers-per-ip", "ip", 3, 3600, "One address asking for codes to many numbers.",
                       distinct="phone", verdict="challenge", flag_ttl=3600),
                _limit("code-unverified-ip", "ip", 3, 3600, "Codes from one address that are never entered.",
                       verdict="challenge", flag_ttl=3600, confirmed_by="code_verified"),
                _limit("code-unverified-prefix", "phone_prefix", 10, 3600, "Texts to one number range that are "
                       "almost never entered: SMS pumping, where the range's owner is paid for each text you send. "
                       "Passable, so pumping can't shut the range for the people in it.",
                       verdict="challenge", passable=True, confirmed_by="code_verified",
                       min_unconfirmed_ratio=0.8),
                _limit("code-surge", "all", 100, 3600, "Codes sent far above the usual rate.", verdict="challenge",
                       surge_factor=5, baseline_windows=168),
            ],
        },
        "verify_code": {
            "description": "Entering a code. Report code_verified when it's right and wrong_code when it isn't.",
            "limits": [
                _limit("verify-number-failures", "phone", 5, 3600, "Wrong codes for one number.",
                       outcome="wrong_code", verdict="challenge"),
                _limit("verify-ip-failures", "ip", 10, 3600, "Wrong codes from one address.", outcome="wrong_code",
                       verdict="challenge", flag_ttl=3600),
            ],
        },
    }, keys={"phone": {"normalize": "digits",
                       "description": "The number a code is sent to, in international format. Only its digits "
                                      "count, so +44 7700 900123 and 447700900123 are one number."},
             "phone_prefix": {"prefix_of": "phone", "digits": 4,
                              "description": "The number's first four digits: its country code and, for a +1 "
                                             "number, its area code."}},
        outcomes={"code_verified": "success", "wrong_code": "failure"})


# Money

def checkout(path: str = "/checkout", success: str = "") -> dict:
    """Card testing: stolen card numbers tried in small payments to see which work. success names the outcome a
    paid order reports, when a hold limit counts on it."""
    outcomes = {"card_declined": "failure"}
    if success:
        outcomes[success] = "success"
    return _part([_route("checkout", path, "checkout", "Where a payment is submitted.")], {
        "checkout": {
            "description": f"Payments. Report card_declined when the processor declines a card and "
                           f"{success or 'success'} when it goes through, with the card's fingerprint from your "
                           "processor as the card key.",
            "limits": [
                _limit("checkout-session-declines", "session", 3, 3600, "Declined cards in one session.",
                       outcome="card_declined", verdict="challenge"),
                _limit("checkout-ip-declines", "ip", 5, 3600, "Declined cards from one address.",
                       outcome="card_declined", verdict="challenge", flag_ttl=3600),
                _limit("checkout-cards-per-session", "session", 3, 3600, "Different cards declined in one session: "
                       "card testing.", distinct="card", outcome="card_declined", verdict="block", flag_ttl=3600),
                _limit("checkout-cards-per-ip", "ip", 4, 3600, "Different cards declined from one address.",
                       distinct="card", outcome="card_declined", verdict="block", flag_ttl=3600),
                _limit("checkout-card-declines", "card", 3, 86400, "One card declined again and again: someone "
                       "guessing its expiry date or security code.", outcome="card_declined", verdict="block",
                       flag_ttl=86400),
                _limit("checkout-decline-surge", "all", 30, 600, "Payments declined far more than usual across "
                       "the whole checkout.", outcome="card_declined", verdict="challenge", min_failure_ratio=0.5),
            ],
        }}, keys={"card": {"description": "The card fingerprint your payment processor returns."}},
        outcomes=outcomes)


def redeem(path: str = "/redeem") -> dict:
    """Token cracking: guessing coupon, voucher, and gift card codes."""
    return _part([_route("redeem", path, "redeem", "Where a coupon, voucher, or gift card code is applied.")], {
        "redeem": {
            "description": "Applying a code. Report invalid_code when it doesn't exist. Name the code's body field "
                           "in KEY_FIELDS (code).",
            "limits": [
                _limit("redeem-ip-invalid", "ip", 10, 3600, "Codes from one address that don't exist.",
                       outcome="invalid_code", verdict="challenge", flag_ttl=3600),
                _limit("redeem-session-invalid", "session", 5, 3600, "Codes in one session that don't exist.",
                       outcome="invalid_code", verdict="challenge"),
                _limit("redeem-client-spread", "fingerprint_ips", 10, 3600, "One client setup trying codes from "
                       "many addresses, nearly all of them wrong: a code guesser on rotating proxies.",
                       outcome="invalid_code", verdict="block", flag_ttl=3600, min_failure_ratio=0.8),
                _limit("redeem-code-tries", "code", 20, 3600, "One code tried very often. A code shared online "
                       "draws many people, so this only challenges.", verdict="challenge"),
                _limit("redeem-surge", "all", 50, 600, "Wrong codes far above the usual rate.",
                       outcome="invalid_code", verdict="challenge", surge_factor=5, baseline_windows=144),
            ],
        }}, keys={"code": {"description": "The coupon, voucher, or gift card code."}},
        outcomes={"invalid_code": "failure"})


def reserve(path: str, action: str, what: str, confirmed: str) -> dict:
    """Denial of inventory: holding stock, seats, or slots without ever buying them."""
    return _part([_route(action, path, action, f"Where a {what} is held before payment.")], {
        action: {
            "description": f"Holding a {what}. Each hold counts once, and each {confirmed} outcome from the same "
                           "session or address confirms one. Raise max if one purchase covers many holds.",
            "limits": [
                _limit(f"{action}-session-unbought", "session", 5, 3600, f"Holds in one session that never became "
                       f"a {confirmed} {what}.", verdict="challenge", confirmed_by=confirmed),
                _limit(f"{action}-ip-unbought", "ip", 15, 3600, "Holds from one address that never became a "
                       "purchase.", verdict="challenge", flag_ttl=3600, confirmed_by=confirmed),
                _limit(f"{action}-surge", "all", 200, 600, "Holds far above the usual rate.", verdict="challenge",
                       surge_factor=5, baseline_windows=144),
            ],
        }}, outcomes={confirmed: "success"})


def transfers(path: str = "/transfers") -> dict:
    return _part([_route("transfers", path, "transfer", "Where money moves between accounts or out of one.")], {
        "transfer": {
            "description": "Moving money. A burst of the same request in two seconds is a race that tries to spend "
                           "one balance twice.",
            "limits": [
                _limit("transfer-race", "ip", 3, 2, "Transfers from one address within two seconds.",
                       verdict="challenge", flag_ttl=600),
                _limit("transfer-race-session", "session", 3, 2, "Transfers from one session within two seconds.",
                       verdict="block", flag_ttl=600),
                _limit("transfer-session-day", "session", 20, 86400, "Transfers from one session in a day.",
                       verdict="hold"),
            ],
        }})


def payouts(path: str = "/payouts") -> dict:
    return _part([_route("payouts", path, "payout", "Where a seller or user withdraws their balance.")], {
        "payout": {
            "description": "Withdrawals. An account needs trust tier 2 (see TRUST_PROVIDER) to withdraw; below it "
                           "the request is held.",
            "min_trust": 2, "below_trust": "hold",
            "limits": [
                _limit("payout-race-session", "session", 3, 2, "Withdrawals from one session within two seconds.",
                       verdict="block", flag_ttl=600),
                _limit("payout-session-day", "session", 5, 86400, "Withdrawals from one session in a day.",
                       verdict="hold"),
            ],
        }})


def payout_account(path: str = "/payout-accounts") -> dict:
    return _part([_route("payout-account", path, "payout_account", "Where a bank account or card for payouts is "
                         "added.")], {
        "payout_account": {
            "description": "Adding a place to send money. An account needs trust tier 3 to add one.",
            "min_trust": 3, "below_trust": "hold",
            "limits": [
                _limit("payout-account-session", "session", 3, 86400, "Payout accounts added in one session in a "
                       "day.", verdict="hold"),
            ],
        }})


def machine_routes() -> dict:
    return _part([
        _route("payment-webhook", "/webhooks/payments/", "payment_webhook", "Your payment processor's "
               "callbacks. List the networks it publishes in allow_networks.", methods=(), kind="machine",
               allow_networks=["192.0.2.20/32"]),
        _route("sms-callback", "/callbacks/sms/REPLACE-WITH-A-SECRET-PATH/", "gateway", "Your SMS or voice "
               "gateway's callbacks. Give the path a secret part and list the gateway's networks.",
               methods=(), kind="machine", allow_networks=["192.0.2.10/32"]),
    ], {
        "payment_webhook": {"description": "Calls from your payment processor.", "limits": []},
        "gateway": {"description": "Calls from your messaging gateway.", "limits": []},
    })


def webhook(path: str = "/webhooks/") -> dict:
    """One caller from another company, such as a payment processor's webhooks."""
    return _part([_route("webhook", path, "webhook", "Calls from another company's servers, such as a payment "
                         "processor's webhooks. List the networks it calls from in allow_networks.", methods=(),
                         kind="machine")], {
        "webhook": {"description": "Calls from other companies' servers.", "limits": []},
    })


# Content

def browse(path: str, what: str) -> dict:
    """Scraping: copying a catalog, listings, or articles page by page."""
    return _part([_route("browse", path, "browse", f"Your {what} pages.", methods=("GET",))], {
        "browse": {
            "description": f"Reading {what}. Pages count by path, so names in the address (/blue-shirt) count "
                           "as well as numbers.",
            "limits": [
                _limit("browse-pages-per-ip", "ip", 300, 600, f"Different {what} pages read from one address in "
                       "ten minutes. Passable, since many people can share an address.", distinct="path",
                       verdict="challenge", flag_ttl=3600, passable=True),
                _limit("browse-pages-per-session", "session", 500, 3600, f"Different {what} pages read in one "
                       "session in an hour: a signed-in scraper that changes address.", distinct="path",
                       verdict="challenge"),
            ],
        }})


def search(path: str = "/search", what: str = "search") -> dict:
    return _part([_route("search", path, "search", f"Your {what}.", methods=("GET",))], {
        "search": {
            "description": f"{what[0].upper() + what[1:]}, which costs more to serve than a page.",
            "limits": [
                _limit("search-ip", "ip", 60, 60, "Searches per minute from one address.", verdict="challenge",
                       passable=True),
                _limit("search-session", "session", 120, 600, "Searches from one session in ten minutes.",
                       verdict="challenge"),
            ],
        }})


def post(action: str, path: str, what: str, per_session: int = 5, per_ip: int = 10) -> dict:
    """Spamming: comments, reviews, listings, or messages posted by a script."""
    return _part([_route(action, path, action, f"Where a {what} is posted.")], {
        action: {
            "description": f"Posting a {what}.",
            "limits": [
                _limit(f"{action}-session", "session", per_session, 600, f"{what[0].upper() + what[1:]}s from one "
                       "session in ten minutes.", verdict="challenge"),
                _limit(f"{action}-ip", "ip", per_ip, 600, f"{what[0].upper() + what[1:]}s from one address in ten "
                       "minutes.", verdict="challenge", passable=True),
            ],
        }})


def messages(path: str = "/messages") -> dict:
    return _part([_route("messages", path, "message", "Where one user messages another.")], {
        "message": {
            "description": "Messages between users. Name the recipient's body field in KEY_FIELDS (recipient).",
            "limits": [
                _limit("message-session", "session", 20, 600, "Messages from one session in ten minutes.",
                       verdict="challenge"),
                _limit("message-recipients-per-session", "session", 20, 3600, "One account messaging many "
                       "different people.", distinct="recipient", verdict="challenge"),
                _limit("message-recipients-per-ip", "ip", 40, 3600, "One address messaging many different people.",
                       distinct="recipient", verdict="challenge", flag_ttl=3600),
            ],
        }}, keys={"recipient": {"description": "The user a message is sent to."}})


def reviews(path: str = "/reviews") -> dict:
    return _part([_route("reviews", path, "review", "Where a review or rating is posted. Put the item's id in "
                         "the path or an id field.")], {
        "review": {
            "description": "Reviews and ratings, which a review farm posts in bulk to lift or sink an item.",
            "limits": [
                _limit("review-items-per-session", "session", 10, 86400, "Different items one account reviews in "
                       "a day.", distinct="object", verdict="challenge"),
                _limit("review-items-per-ip", "ip", 20, 86400, "Different items reviewed from one address in a "
                       "day.", distinct="object", verdict="challenge"),
            ],
        }})


# Software and APIs

def api(path: str = "/api/") -> dict:
    return _part([_route("api", path, "api", "Your API, called by your customers' own programs. A machine route, "
                         "so browser checks are skipped; what the requests carry is still checked.", methods=(),
                         kind="machine")], {
        "api": {
            "description": "API calls. Name the header that carries the key in KEY_HEADERS (api_key).",
            "limits": [
                _limit("api-key-rate", "api_key", 600, 60, "Calls per minute with one key.", verdict="challenge"),
                _limit("api-key-networks", "api_key", 20, 3600, "One key used from many networks: shared or leaked. "
                       "Raise max for customers who call from many servers.", distinct="ip", verdict="challenge"),
                _limit("api-bad-keys", "ip", 20, 600, "Wrong or revoked keys from one address: someone guessing "
                       "keys.", outcome="failure", verdict="block", flag_ttl=3600),
            ],
        }}, keys={"api_key": {"description": "The API key a call carries. Only a salted hash is kept."}})


def export(path: str = "/export") -> dict:
    return _part([_route("export", path, "export", "Where a user downloads their data in bulk.", methods=())], {
        "export": {
            "description": "Bulk downloads of data, which a stolen session uses to take everything at once.",
            "limits": [
                _limit("export-session", "session", 5, 3600, "Exports from one session in an hour.",
                       verdict="challenge"),
                _limit("export-ip", "ip", 10, 3600, "Exports from one address in an hour.", verdict="challenge"),
            ],
        }})


def invites(path: str = "/invites") -> dict:
    return _part([_route("invites", path, "invite", "Where a user invites someone by email. The email field is "
                         "the target (TARGET_FIELDS).")], {
        "invite": {
            "description": "Invitations, which spammers use to send mail from your domain.",
            "limits": [
                _limit("invite-session", "session", 20, 3600, "Different people one account invites in an hour.",
                       distinct="target", verdict="challenge"),
                _limit("invite-ip", "ip", 50, 3600, "Different people invited from one address in an hour.",
                       distinct="target", verdict="challenge", flag_ttl=3600),
            ],
        }})


def outbound_urls(path: str = "/integrations/webhooks") -> dict:
    return _part([_route("outbound-webhooks", path, "outbound_url", "Where a user gives you a URL that your "
                         "server will call, such as a webhook or an import.")], {
        "outbound_url": {
            "description": "URLs your server fetches. A URL aimed inside your network blocks the request, and an "
                           "account needs trust tier 3.",
            "min_trust": 3, "below_trust": "hold", "fetches_urls": True, "limits": [],
        }})


def subscribe(path: str = "/subscribe") -> dict:
    return _part([_route("subscribe", path, "subscribe", "Where someone signs up for your newsletter.")], {
        "subscribe": {
            "description": "Newsletter sign-ups, which bots fill with other people's addresses.",
            "limits": [
                _limit("subscribe-ip", "ip", 3, 3600, "Sign-ups from one address in an hour.", verdict="challenge"),
                _limit("subscribe-surge", "all", 50, 3600, "Sign-ups far above the usual rate.", verdict="challenge",
                       surge_factor=5, baseline_windows=168),
            ],
        }})


def records(path: str = "/statements/") -> dict:
    return _part([_route("records", path, "records", "Pages that show one record each, such as a statement or "
                         "an order.", methods=("GET",))], {
        "records": {
            "description": "Reading one record at a time. A script walking record numbers reads far more of them "
                           "than a person does.",
            "limits": [
                _limit("record-harvest", "ip_objects", 100, 600, "Different records read from one address.",
                       verdict="challenge", flag_ttl=3600),
                _limit("record-probe", "fingerprint_objects", 30, 600, "Records one client setup asks for that it "
                       "can't open.", outcome="failure", verdict="challenge", min_failure_ratio=0.5),
                _limit("record-missing", "ip", 3, 600, "One address asking for records that don't exist: someone "
                       "guessing record numbers. The request after the third is challenged.", outcome="not_found",
                       verdict="challenge", passable=True),
            ],
        }})


# WordPress

# WordPress and WooCommerce end each cookie's name with a hash of the site's address, so these name its start.
WORDPRESS_SESSIONS = ("wordpress_logged_in_*",)
WOOCOMMERCE_SESSIONS = ("wp_woocommerce_session_*",)
SAVES = ("POST", "PUT", "PATCH")
# What the path of a sign-in under /wp-json/ ends in, besides SIGN_IN_ENDS. Each counts in any folder there, as in
# /wp-json/jwt-auth/v1/token, because only a request that carries a password matches.
REST_SESSION_ENDS = ["token", "auth", "authenticate", "session", "sessions"]


def _saves(name: str, path: str, what: str) -> dict:
    """A route that lets an editor's own words through. It takes only requests that send the cookie of someone who is
    signed in; without one, the request gets the route for the rest of the path, and every check. The cookie's name is
    all Oluso sees, and anyone can send one, so this action keeps the checks that edit_verified drops."""
    return _route(name, path, "edit", f"Where the editor saves {what}. Only for a request with the cookie of someone "
                  "who is signed in, because an editor may write what counts as an attack from anyone else.",
                  methods=SAVES, cookies=list(WORDPRESS_SESSIONS))


def _at_index_php(routes: List[dict]) -> List[dict]:
    """routes, and each one under /wp-json/ once more under /index.php/wp-json/. WordPress serves the REST API there
    too, and a site whose permalinks start with /index.php/ uses no other address for it."""
    return routes + [dict(route, name=f"{route['name']}-index", path_prefix="/index.php" + route["path_prefix"],
                          description=f"{route['name']}, on a site whose permalinks start with /index.php/.")
                     for route in routes if route["path_prefix"].startswith("/wp-json/")]


def _scripts(name: str, folder: str, depth: int, what: str) -> List[dict]:
    """Routes for the PHP files under a folder that has a route of its own, ahead of that route. A path_prefix can't
    skip folders, so each depth needs one. A file deeper than that gets the folder's route."""
    routes = []
    for level in range(1, depth + 1):
        below = "".join(f"{{folder_{n}}}/" for n in range(1, level))
        text = what if level == 1 else f"The same, for a file {level} levels down."
        routes.append(_route(name if level == 1 else f"{name}-{level}", f"{folder}{below}{{file}}.php", "site_scripts",
                             text, methods=("GET", "HEAD")))
    return routes


def _rest_sign_in() -> List[dict]:
    """Routes for the sign-ins that plugins and themes add under /wp-json/, ahead of the route for the rest of it."""
    return [
        _route("rest-sign-in-guess", "/wp-json/", "login", "Sign-ins that a plugin or theme adds to the REST API, "
               "known by how their path ends.", path_ends=list(SIGN_IN_ENDS)),
        _route("rest-session-guess", "/wp-json/", "login", "The same, at a path that ends in a word with other uses "
               "too, such as /wp-json/jwt-auth/v1/token. Only a request that carries a password counts.",
               path_ends=list(REST_SESSION_ENDS), fields=list(PASSWORD_FIELDS))]


def wordpress() -> dict:
    """The paths every WordPress site has. Scanners look for them on every site, so a policy that doesn't name them
    counts a WordPress site's own readers as scanning. Several routes here only name a path for that reason.

    guesses holds the routes that go by how a path ends, which a policy lists last."""
    login = sign_in("/wp-login.php")
    login["routes"][0]["description"] = ("Sign-in, lost password, and registration, which all post here with a "
                                         "different ?action=.")
    login["actions"]["login"]["description"] = (
        "Sign-in, lost password, and registration. WordPress shows the form again with a 200 when a sign-in fails, so "
        "report failure with the outcome, as the WordPress plugin does. Outside the plugin, set TARGET_FIELDS to log, "
        "user_login, username, and email.")
    # The plugin sends no file contents, so a registration form that takes a file is always unread. A puzzle lets the
    # person through, and padding a sign-in to hide what's in it still costs one.
    login["actions"]["login"]["weights"] = {"unread_input": 50}
    login["actions"]["login"]["forbidden_fields"] = ["wp_capabilities", "wp_user_level"]
    login["actions"]["login"]["limits"] += [
        _limit("login-names-per-ip", "ip", 60, 3600, "One address naming many accounts, whatever the answer: reset "
               "emails sent to a list of names, sign-ups in bulk, or stuffing that nothing reports as failed. "
               "Passable, because an office shares an address.", distinct="target", verdict="challenge",
               passable=True),
        _limit("login-account-hour", "target", 15, 3600, "Sign-ins and reset emails for one account in an hour: "
               "someone flooding one person's inbox. Passable, so the owner still gets in.", verdict="challenge",
               passable=True),
    ]
    comment = post("comment", "/wp-comments-post.php", "comment")
    version = ("A {}'s version notes, which readers never open and scanners read to find old versions. {{content}} "
               "stands for wp-content, so that the route doesn't make the path one of the site's own: it still counts "
               "as scanning.")
    files = ("Files that a {}'s pages load in the reader's browser, such as a PDF viewer, a search script, or an "
             "animation. A POST here still counts as scanning. If a plugin's pages post to a file of its own, add a "
             "route for the file.")
    scripts = ("A {0}'s PHP files. A page may load a few, and scanners ask for them to find a {0} with a known hole. "
               "If a program of yours calls one, such as a scheduled job, add a route for the file before this one.")
    return dict(_part(login["routes"] + comment["routes"] + _at_index_php([
        _route("sign-in-page", "/wp-login.php", "default", "The sign-in page itself, and the links WordPress emails "
               "for a new password.", methods=()),
        _route("admin-ajax", "/wp-admin/admin-ajax.php", "ajax", "Calls that themes and plugins make from the pages "
               "readers open.", methods=()),
        _saves("save-post-classic", "/wp-admin/post.php", "a post in the classic editor"),
        _route("admin", "/wp-admin/", "default", "The dashboard.", methods=()),
        _route("xmlrpc", "/xmlrpc.php", "xmlrpc", "The old remote API. Most sites don't need it. If nothing you use "
               "calls it, turn it off in your web server.", methods=()),
        _route("current-user", "/wp-json/wp/v2/users/me", "default", "Who is signed in, which themes and the "
               "editor ask often.", methods=()),
        _route("user-list", "/wp-json/wp/v2/users", "users", "The REST API's list of authors, which gives away "
               "sign-in names.", methods=()),
        _saves("save-post", "/wp-json/wp/v2/posts", "a post"),
        _saves("save-page", "/wp-json/wp/v2/pages", "a page"),
        _route("rest-api", "/wp-json/", "default", "The REST API, which the block editor, embeds, and many plugins "
               "call.", methods=()),
        _route("uploads", "/wp-content/uploads/", "default", "Files readers open, such as PDFs. A POST here still "
               "counts as scanning, and so does any request for a server script, such as x.php or x.phtml/a.png. Turn "
               "PHP off for this folder in your web server.", methods=("GET", "HEAD")),
        _route("plugin-version", "/{content}/plugins/{plugin}/readme.txt", "default", version.format("plugin"),
               methods=("GET", "HEAD")),
        _route("plugin-changes", "/{content}/plugins/{plugin}/changelog.txt", "default", version.format("plugin"),
               methods=("GET", "HEAD")),
        _route("theme-version", "/{content}/themes/{theme}/readme.txt", "default", version.format("theme"),
               methods=("GET", "HEAD")),
        *_scripts("plugin-scripts", "/wp-content/plugins/{plugin}/", 5, scripts.format("plugin")),
        *_scripts("theme-scripts", "/wp-content/themes/{theme}/", 5, scripts.format("theme")),
        *_scripts("core-php", "/wp-includes/js/", 2, "PHP files among WordPress's own scripts. An editor's page loads "
                  "one."),
        _route("plugin-files", "/wp-content/plugins/", "site_files", files.format("plugin"), methods=("GET", "HEAD")),
        _route("theme-files", "/wp-content/themes/", "site_files", files.format("theme"), methods=("GET", "HEAD")),
        _route("core-scripts", "/wp-includes/js/", "site_files", "Files that WordPress's own scripts load. The rest of "
               "/wp-includes/ still counts as scanning, except page assets.", methods=("GET", "HEAD")),
    ]), {
        **login["actions"], **comment["actions"],
        "ajax": {
            "description": "Calls from themes and plugins. A page can make many, so there's no limit of its own. A "
                           "page builder saves a whole page in one call, with more fields than Oluso reads, so that "
                           "counts for little here.",
            "weights": {"unread_input": 5},
            "limits": [],
        },
        "edit": {
            "description": "Saving a post or page, for a request that names the cookie of someone who is signed in. "
                           "A post about SQL holds SQL, and a page with an embed holds a script, so those count for "
                           "little here. Nothing says that the cookie is real, so a link to a local address still "
                           "blocks the save; see edit_verified. A route with this action needs cookies, as save-post "
                           "has. For a custom post type, copy that route.",
            "weights": {"sql_injection": 20, "command_injection": 20, "injection_probe": 10, "sql_probe": 0,
                        "internal_url_mention": 0},
            "limits": [
                _limit("edit-ip-refused", "ip", 20, 600, "Saves from one address that WordPress refuses: someone with "
                       "a made-up cookie. An editor who is signed out while a page is open sends one a minute.",
                       outcome="failure", verdict="challenge"),
            ],
        },
        "edit_verified": {
            "description": "Saving what an editor writes, once WordPress says that the sign-in is real and that the "
                           "person can write posts. The WordPress plugin asks, and names this action for posts, pages, "
                           "patterns, templates, products, and the classic editor's autosaves. A guide to a router may "
                           "link to 192.168.1.1 here. Don't give this action to a route, because a route can't tell a "
                           "real sign-in from a made-up one.",
            "weights": {"sql_injection": 20, "command_injection": 20, "injection_probe": 10, "sql_probe": 0,
                        "internal_url_mention": 0, "single_label_url": 0, "ip_literal_url": 0, "open_redirector": 0,
                        "unread_input": 5},
            "disabled": ["internal_url", "script_injection"],
            "limits": [],
        },
        "site_files": {
            "description": "Files of plugins, themes, and WordPress itself that aren't PHP, and PHP files deeper than "
                           "the routes for them reach.",
            "limits": [
                _limit("site-files-missing", "ip", 10, 3600, "Different files that don't exist, asked for from one "
                       "address, and hardly any that do: someone guessing which plugins the site has. Passable, "
                       "because a page can point at missing files too.", distinct="path", outcome="not_found",
                       verdict="challenge", flag_ttl=3600, min_failure_ratio=0.8, passable=True),
            ],
        },
        "site_scripts": {
            "description": "PHP files of plugins, themes, and WordPress itself. A reader's browser may load a few. One "
                           "oddity is enough for a challenge here, such as a script's user agent or a missing header. "
                           "A stray quote in a search, a double slash in a theme's link, and Tor each count for less "
                           "than that.",
            "challenge_at": 25,
            "weights": {"sql_probe": 20, "path_variant": 20, "tor": 20},
            "limits": [
                _limit("site-scripts-missing", "ip", 5, 3600, "Different PHP files that don't exist, asked for from "
                       "one address: someone guessing which plugins the site has. Passable, because an office shares "
                       "an address.", distinct="path", outcome="not_found", verdict="challenge", flag_ttl=3600,
                       passable=True),
                _limit("site-scripts-walked", "ip", 10, 3600, "Different PHP files asked for from one address, "
                       "whatever the site answered. Every reader loads the same few, so a shared address doesn't add "
                       "up. Passable, in case your pages load more.", distinct="path", verdict="challenge",
                       passable=True),
            ],
        },
        "page_password": {
            "description": "Opening a page that has a password, which posts to /wp-login.php?action=postpass. Its "
                           "visitors share one password and have no account, so a class can open it together. The path "
                           "can't tell it from a sign-in, so the WordPress plugin names this action.",
            "limits": [
                _limit("page-password-ip", "ip", 60, 300, "Tries from one address in five minutes. Passable, and it "
                       "sets no flag, because a school shares an address.", verdict="challenge", passable=True),
            ],
        },
        "mixed_form": {
            "description": "A request that is two things at once: a WooCommerce sign-in, reset, or registration form "
                           "together with a saved card, a comment, or a REST call, or a REST call named with "
                           "?rest_route= at the address of another page. WordPress may act on both, and each has "
                           "limits that the other's action lacks. No page sends one, so it's refused. The WordPress "
                           "plugin names this action.",
            "challenge_at": 0, "block_at": 0, "limits": [],
        },
        "xmlrpc": {
            "description": "XML-RPC, which attackers use to guess passwords and to send pingbacks at other sites. Its "
                           "callers are programs, and no program solves a challenge, so each limit stops them.",
            "limits": [
                _limit("xmlrpc-ip-failures", "ip", 10, 3600, "Failed sign-ins over XML-RPC from one address.",
                       outcome="failure", verdict="challenge"),
                _limit("xmlrpc-ip-rate", "ip", 60, 300, "Calls from one address in five minutes.",
                       verdict="challenge"),
                _limit("xmlrpc-failure-surge", "all", 30, 600, "XML-RPC sign-ins failing far more than usual, from "
                       "many addresses.", outcome="failure", verdict="challenge", min_failure_ratio=0.7),
                _limit("xmlrpc-surge", "all", 300, 600, "Calls far above the usual rate: a pingback flood that uses "
                       "your site against another.", verdict="challenge", surge_factor=5, baseline_windows=144),
            ],
        },
        "users": {
            "description": "Reading author records. The editor reads a few, and a script that collects sign-in names "
                           "walks their numbers or the list's pages. A single page of the list looks like anyone's, "
                           "so to hide it, turn it off in WordPress for visitors who aren't signed in.",
            "limits": [
                _limit("users-refused", "ip", 5, 3600, "Different author records one address may not read.",
                       distinct="path", outcome="failure", verdict="challenge"),
                _limit("users-missing", "ip", 5, 3600, "Different author records that don't exist, asked for from "
                       "one address.", distinct="path", outcome="not_found", verdict="challenge"),
                _limit("users-read", "ip", 30, 600, "Different author records read from one address in ten minutes. "
                       "Passable, because a newsroom shares an address.", distinct="path", verdict="challenge",
                       passable=True),
                _limit("users-rate", "ip", 100, 600, "Requests for authors from one address in ten minutes, whatever "
                       "they name. A script that walks the list with ?page= or ?include= stays on one path.",
                       verdict="challenge", passable=True),
            ],
        },
    }, outcomes={"sign_in_failed": "failure"}, global_limits=[
        _limit("session-clone", "session_clients", 2, 3600, "A signed-in session used by three different programs, "
               "such as a cookie copied from a browser into scripts. The second is WordPress itself: Site Health and "
               "the file editor call the site with the signed-in person's cookies. Passable, because a designer who "
               "previews phones in a browser's developer tools changes programs too. A script can't open the puzzle.",
               verdict="challenge", passable=True),
        # Chrome's developer tools offer 13 devices unless you add more. Without version numbers, they are 10 programs.
        # With the desktop browser and WordPress itself, that makes 12.
        _limit("session-clone-many", "session_clients", 12, 3600, "A signed-in session used by more programs than a "
               "browser's developer tools offer devices: a copied cookie sent from many tools, or from one that keeps "
               "changing its name. A solved puzzle doesn't lift this. It lifts by itself once the past hour holds 12 "
               "or fewer.", verdict="block"),
        # A theme can sign people in through admin-ajax.php, and a plugin at any REST path. The path doesn't say so, and
        # the plugin learns it only when WordPress refuses the password. These count on every path.
        _limit("sign-in-failures-ip", "ip", 10, 900, "Failed sign-ins from one address where no route expects one, "
               "such as admin-ajax.php. Passable, because an office can share the address.", outcome="sign_in_failed",
               verdict="challenge", passable=True),
        _limit("sign-in-failures-ip-many", "ip", 30, 3600, "The same, past what a shared address sees, when little "
               "else comes from it.", outcome="sign_in_failed", verdict="challenge", flag_ttl=3600,
               min_failure_ratio=0.5),
        _limit("sign-in-failures-spread", "fingerprint_ips", 10, 3600, "One client setup failing to sign in from many "
               "addresses, nearly every time: a password spray over proxies.", outcome="sign_in_failed",
               verdict="challenge", flag_ttl=3600, min_failure_ratio=0.8),
    ]), guesses=_at_index_php(_rest_sign_in()))


def woocommerce() -> dict:
    """What a WooCommerce store adds to wordpress(). Declined cards count across the whole site, because the classic
    checkout posts to the page the shopper is on (/?wc-ajax=checkout), and a route can't tell that from the path.
    WooCommerce also takes its sign-in, reset, registration, and saved-card forms on any page. The WordPress plugin sees
    the fields and names login or save_card for them; the routes here are for the pages that show those forms."""
    card = "Where the checkout block submits a payment{}."
    batch = "{}. One request can hold 25 calls, and each can be a payment."
    return _part(_at_index_php([
        _route("save-card", "/my-account/add-payment-method/", "save_card", "Where a shopper saves a card. Your "
               "processor checks each one, so card testers use it like a checkout."),
        _route("store-lost-password", "/my-account/lost-password/", "login", "Where a shopper asks for a new "
               "password."),
        _route("store-account-pages", "/my-account/{page}", "default", "What a signed-in shopper changes, such as an "
               "address, and what plugins add, such as a form that takes a photo."),
        _route("store-account", "/my-account/", "login", "Where shoppers sign in and register. Change it, and the "
               "routes under it, if your account page has another address."),
        _route("checkout-block", "/wp-json/wc/store/v1/checkout", "checkout", card.format(""), methods=()),
        _route("checkout-block-old", "/wp-json/wc/store/checkout", "checkout", card.format(", without a version"),
               methods=()),
        _route("cart-batch", "/wp-json/wc/store/v1/batch", "batch", batch.format("The cart block's changes"),
               methods=()),
        _route("cart-batch-old", "/wp-json/wc/store/batch", "batch", batch.format("The same, without a version"),
               methods=()),
        _route("rest-batch", "/wp-json/batch/v1", "batch", batch.format("WordPress's own batches, which the editor "
               "sends"), methods=()),
        _route("checkout", "/checkout/", "checkout", "The checkout page without its script, and the page for paying "
               "an existing order. Change it if your checkout page has another address."),
    ]), {
        "checkout": {
            "description": "Payments. The WordPress plugin reports card_declined when the shopper's own request "
                           "fails to pay. The limits on declines are in global_limits.",
            "limits": [
                _limit("checkout-decline-surge", "all", 30, 600, "Payments declined far more than usual across "
                       "the whole checkout.", outcome="card_declined", verdict="challenge", min_failure_ratio=0.5),
            ],
        },
        "batch": {
            "description": "Many REST calls in one request. The plugin reports one declined card for all of them, and "
                           "the cart block and the editor never pay in a batch, so these limits stop a card tester "
                           "sooner than the ones in global_limits.",
            "limits": [
                _limit("batch-ip-declines", "ip", 1, 3600, "A batch with a declined card from one address. Passable, "
                       "because many shoppers can share an address.", outcome="card_declined", verdict="challenge",
                       flag_ttl=3600, passable=True),
                _limit("batch-ip-declines-many", "ip", 4, 3600, "Batch after batch with a declined card from one "
                       "address: as many as 100 cards.", outcome="card_declined", verdict="challenge", flag_ttl=3600),
                _limit("batch-session-declines", "session", 3, 3600, "Batches with a declined card in one session.",
                       outcome="card_declined", verdict="block", flag_ttl=3600),
            ],
        },
        "save_card": {
            "description": "Saving a card to an account. Nothing reports a declined one, so every try counts. The "
                           "WordPress plugin names this action wherever the form posts.",
            "limits": [
                _limit("save-card-session", "session", 5, 3600, "Cards saved in one session in an hour.",
                       verdict="challenge"),
                _limit("save-card-ip", "ip", 15, 3600, "Cards saved from one address in an hour. Passable, because "
                       "many people can share an address.", verdict="challenge", passable=True),
            ],
        },
    }, keys={"card": {"description": "The card fingerprint your payment processor returns."}},
        outcomes={"card_declined": "failure"}, global_limits=[
            _limit("declines-session", "session", 3, 3600, "Declined cards in one session. Passable, because a "
                   "shopper's own card can fail a few times.", outcome="card_declined", verdict="challenge",
                   passable=True),
            _limit("declines-session-many", "session", 8, 3600, "Declined cards in one session, past what a shopper "
                   "tries: card testing.", outcome="card_declined", verdict="block", flag_ttl=3600),
            _limit("declines-ip", "ip", 5, 3600, "Declined cards from one address. Passable, because many shoppers "
                   "can share an address.", outcome="card_declined", verdict="challenge", passable=True),
            _limit("declines-ip-many", "ip", 20, 3600, "Declined cards from one address, past what a shared one "
                   "sees.", outcome="card_declined", verdict="challenge", flag_ttl=3600),
            _limit("declines-card", "card", 3, 86400, "One card declined again and again: someone guessing its "
                   "expiry date or security code.", outcome="card_declined", verdict="block", flag_ttl=86400),
        ])


# Templates

def base(version: str, description: str) -> dict:
    """What every policy starts from: shadow mode, the default action, the global limits, and the decoy."""
    return {
        "version": version,
        "description": description,
        "mode": "shadow",
        "session_keys": ["sessionid"],
        "address_flag_verdict": "challenge",
        "routes": [copy.deepcopy(DECOY)],
        "actions": {"default": copy.deepcopy(DEFAULT_ACTION)},
        "global_limits": copy.deepcopy(GLOBAL_LIMITS),
    }


_SETUP = ("Change each route's path to yours, set session_keys to the cookie your framework uses for sessions, and "
          "report the outcomes this policy names (the X-Oluso-Outcome header or your adapter's outcome attribute).")
_WORDPRESS_SETUP = ("The paths and cookies are WordPress's own. If WordPress is in a folder such as /blog/, put the "
                    "folder in front of each path. The WordPress plugin reports the outcomes this policy names.")


def _compose(name: str, summary: str, *parts: dict, setup: str = _SETUP, session_keys=("sessionid",)) -> dict:
    data = base(f"{name}-template-1", f"{summary} Starts in shadow mode. {setup} Then replay your logs with "
                "python -m oluso.replay and enforce one route at a time.")
    data["session_keys"] = list(session_keys)
    routes: List[dict] = []
    keys: Dict[str, dict] = {}
    outcomes: Dict[str, str] = {}
    for part in parts:
        routes += part["routes"]
        data["actions"].update(part["actions"])
        keys.update(part["keys"])
        outcomes.update(part["outcomes"])
        data["global_limits"] = merge_limits(data["global_limits"], part.get("global_limits", []))
    data["routes"] = routes + data["routes"]
    if "login" in data["actions"]:
        # A machine route for a whole folder would take the sign-ins in it, so each gets guesses of its own.
        for route in routes:
            if route["name"] == "api":
                data["routes"] += guessed_sign_in(route["path_prefix"], route["kind"])
        for part in parts:
            data["routes"] += part.get("guesses", [])
        data["routes"] += guessed_sign_in()
        data["actions"].update(copy.deepcopy(UNREAD_SESSION))
    if keys:
        data["keys"] = keys
    if outcomes:
        data["outcomes"] = outcomes
    return data


def ssh() -> dict:
    """A server's SSH sign-ins, as python -m oluso ssh reads them from its log (see oluso.sshd). It stands alone: none
    of the web limits apply to a sign-in log."""
    return {
        "version": "ssh-template-1",
        "description": "For a server that takes SSH sign-ins: password and key guessing, usernames tried from many "
                       "addresses, scanners, and anything that isn't an SSH client. Starts in shadow mode. Run "
                       "python -m oluso ssh on the server's sign-in log and read its events for a day, then turn "
                       "its blocks into a firewall list with python -m oluso blocklist.",
        "mode": "shadow",
        "address_flag_verdict": "block",
        "decoy_flag_ttl": 86400,
        "keys": {"user": {}},
        "outcomes": {"unknown_user": "failure"},
        "global_limits": [],
        "routes": [
            _route("ssh-sign-in", "/ssh/attempt", "ssh_sign_in", "A try to sign in that failed, with a password "
                   "or a key.", methods=(), kind="machine"),
            _route("ssh-accepted", "/ssh/accepted", "ssh_accepted", "A sign-in sshd accepted.", methods=(),
                   kind="machine"),
            _route("ssh-probe", "/ssh/probe", "default", "Something that isn't an SSH client, such as a web "
                   "request sent to the SSH port, or a connection that broke the protocol. The address is "
                   "blocked for a day.", methods=(), kind="machine", decoy=True),
            _route("ssh-left", "/ssh/left", "ssh_left", "A connection that closed before it tried to sign in: a "
                   "port scanner, or a tool that reads the server's host keys.", methods=(), kind="machine"),
        ],
        "actions": {
            "default": {"description": "Every route no other action covers.", "challenge_at": 60,
                        "block_at": 100},
            "ssh_sign_in": {
                "description": "Failed sign-ins. Each limit stops the try that goes past it, and those after.",
                "challenge_at": 60, "block_at": 100,
                "limits": [
                    _limit("ssh-unknown-user", "ip", 1, 86400, "A try for a user the server doesn't have. One is "
                           "let through, for a typo; the next try from that address, for any user, is stopped "
                           "for a day.", outcome="unknown_user", verdict="block", flag_ttl=86400),
                    _limit("ssh-guessing", "ip", 5, 600, "Five failed sign-ins from one address in ten minutes. "
                           "The address is stopped for an hour, and longer when it comes back.", outcome="failure",
                           verdict="block", flag_ttl=3600),
                    _limit("ssh-slow-guessing", "ip", 10, 86400, "Ten failed sign-ins from one address in a day, "
                           "spaced out to stay under the ten minute limit.", outcome="failure", verdict="block",
                           flag_ttl=86400),
                    _limit("ssh-user-spray", "user", 20, 3600, "Failed sign-ins for one user from twenty "
                           "addresses in an hour: many machines trying one name. Tries for that user are stopped "
                           "while it lasts. Its accepted sign-ins are not.", distinct="ip", outcome="failure",
                           verdict="block"),
                ],
            },
            "ssh_accepted": {"description": "Accepted sign-ins. Oluso stops none of them. One from an address it "
                                            "blocked is flagged, because that sender got in or the firewall list "
                                            "is out of date.", "challenge_at": 60, "block_at": 100},
            "ssh_left": {
                "description": "Connections that closed before they tried to sign in.",
                "challenge_at": 60, "block_at": 100,
                "limits": [_limit("ssh-connect-and-leave", "ip", 10, 3600, "Ten connections from one address in "
                                  "an hour that close before they try to sign in: a scanner.", verdict="block",
                                  flag_ttl=3600)],
            },
        },
    }


def _accounts(verified: bool = False) -> Tuple[dict, ...]:
    return sign_in(), password_reset(), sign_up(verified=verified)


TEMPLATES: Dict[str, Tuple[str, Callable[[], dict]]] = {
    "basic": ("Any small site: sign-in, sign-up, and a contact form.", lambda: _compose(
        "basic", "For any small site with sign-in, sign-up, and a contact form.", *_accounts(),
        post("contact", "/contact", "contact message", per_session=3, per_ip=3))),
    "store": ("Online stores: card testing, coupon guessing, scraping, and limited stock.", lambda: _compose(
        "store", "For an online store: card testing at checkout, coupon and gift card guessing, catalog "
        "scraping, held stock, and review spam.", *_accounts(), codes(), checkout(success="purchased"), redeem(),
        reserve("/reserve", "reserve", "limited item", "purchased"), browse("/products/", "product"), search(),
        reviews())),
    "saas": ("Software and APIs: trial farming, API key abuse, bulk exports, and invite spam.", lambda: _compose(
        "saas", "For software sold online: free trial farming, API key sharing and guessing, bulk exports, "
        "invite spam, webhooks aimed inside your network, and card testing on the billing page.",
        *_accounts(verified=True), codes(), api(), export(), invites(), outbound_urls(),
        checkout("/billing/checkout"))),
    "marketplace": ("Marketplaces: fake listings, message spam, review farms, and seller payouts.", lambda: _compose(
        "marketplace", "For a marketplace: fake listings, message spam, review farms, listing scrapers, "
        "card testing, and seller payouts.", *_accounts(), codes(), browse("/listings/", "listing"), search(),
        post("listing", "/listings/new", "listing", per_session=5, per_ip=10), messages(), reviews(), checkout(),
        payouts(), payout_account())),
    "wallet": ("Wallets, gift cards, and payouts: account takeover, races, and payout changes.", lambda: _compose(
        "wallet", "For a business that holds balances: account takeover, double-spend races, payout account "
        "changes, record scraping, and callbacks from payment and messaging providers. Pair it with "
        "oluso.money, which watches the money itself.", *_accounts(), codes(), transfers(), payout_account(),
        records(), machine_routes())),
    "bookings": ("Tickets and bookings: held seats or slots, availability scraping, and card testing.", lambda: _compose(
        "bookings", "For tickets, tables, rooms, or appointments: seats and slots held and never booked, "
        "availability scraping, card testing, and voucher guessing.", *_accounts(), codes(),
        search("/availability", "availability search"), reserve("/reservations", "reserve", "seat or slot",
                                                                "booked"),
        checkout(success="booked"), redeem())),
    "content": ("Publishers and communities: scraping, comment spam, and newsletter abuse.", lambda: _compose(
        "content", "For a publisher or community: article scraping, comment spam, and newsletter sign-up "
        "abuse.", *_accounts(), browse("/articles/", "article"), search(),
        post("comment", "/comments", "comment", per_session=5, per_ip=10), subscribe())),
    "wordpress": ("WordPress sites: sign-in guessing, comment spam, XML-RPC, and author lists.", lambda: _compose(
        "wordpress", "For a WordPress site: password guessing, reset and sign-up abuse, comment spam, XML-RPC, and "
        "scripts that collect authors' sign-in names.", wordpress(), setup=_WORDPRESS_SETUP,
        session_keys=WORDPRESS_SESSIONS)),
    "woocommerce": ("WooCommerce stores: everything in wordpress, and card testing.", lambda: _compose(
        "woocommerce", "For a WooCommerce store: everything in the wordpress template, and card testing at each "
        "checkout.", woocommerce(), wordpress(), setup=_WORDPRESS_SETUP,
        session_keys=WORDPRESS_SESSIONS + WOOCOMMERCE_SESSIONS)),
}

# Templates for what a server's logs show, not a web app's routes. They share the policy language and none of the web
# pieces, so they're kept apart from the templates for each kind of business.
SERVER_TEMPLATES: Dict[str, Tuple[str, Callable[[], dict]]] = {
    "ssh": ("Servers: SSH password and key guessing, scanners, and usernames tried from many addresses.", ssh),
}


def template(name: str) -> dict:
    """A fresh copy of a template's policy, ready to save as JSON."""
    return copy.deepcopy((TEMPLATES.get(name) or SERVER_TEMPLATES[name])[1]())
