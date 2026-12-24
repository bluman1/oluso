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
    _limit("ip-rate", "ip", 120, 60, "Requests per minute from one address. Passable, because a carrier or office "
           "address carries many people.", verdict="challenge", passable=True),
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


def _part(routes=(), actions=None, keys=None, outcomes=None) -> dict:
    return {"routes": list(routes), "actions": dict(actions or {}), "keys": dict(keys or {}),
            "outcomes": dict(outcomes or {})}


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


def sign_up(path: str = "/signup", verified: bool = False) -> dict:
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
        routes.append(_route("verify-email", "/verify-email", "verify_email", "The link in your verification "
                             "email. Report email_verified when it works.", methods=("GET",)))
        actions["verify_email"] = {"description": "Opening a verification link.", "limits": []}
    actions["signup"] = {
        "description": "Account creation. Fields that would make the new account an admin are refused.",
        "challenge_at": 50, "block_at": 90, "weights": {"unread_input": 90},
        "forbidden_fields": ["is_admin", "is_staff", "is_superuser", "role", "permissions"],
        "limits": limits,
    }
    return _part(routes, actions, outcomes=outcomes)


def codes() -> dict:
    """One-time codes sent by text message, which the business pays for per message."""
    return _part([
        _route("send-code", "/codes/send", "send_code", "Where your app asks for a sign-in or verification code."),
        _route("verify-code", "/codes/verify", "verify_code", "Where the code is entered."),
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


# Templates

def _compose(name: str, summary: str, *parts: dict) -> dict:
    routes: List[dict] = []
    actions = {"default": copy.deepcopy(DEFAULT_ACTION)}
    keys: Dict[str, dict] = {}
    outcomes: Dict[str, str] = {}
    for part in parts:
        routes += part["routes"]
        actions.update(part["actions"])
        keys.update(part["keys"])
        outcomes.update(part["outcomes"])
    data = {
        "version": f"{name}-template-1",
        "description": f"{summary} Starts in shadow mode. Change each route's path to yours, set session_keys to "
                       "the cookie your framework uses for sessions, and report the outcomes this policy names "
                       "(the X-Oluso-Outcome header or your adapter's outcome attribute). Then replay your logs "
                       "with python -m oluso.replay and enforce one route at a time.",
        "mode": "shadow",
        "session_keys": ["sessionid"],
        "address_flag_verdict": "challenge",
        "routes": routes + [copy.deepcopy(DECOY)],
        "actions": actions,
        "global_limits": copy.deepcopy(GLOBAL_LIMITS),
    }
    if keys:
        data["keys"] = keys
    if outcomes:
        data["outcomes"] = outcomes
    return data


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
}


def template(name: str) -> dict:
    """A fresh copy of a template's policy, ready to save as JSON."""
    return copy.deepcopy(TEMPLATES[name][1]())
