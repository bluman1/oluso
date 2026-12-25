// Written by python -m tests.discover.record from oluso/discover.json, oluso/templates.py, and the rule packs:
// change those, not this file.
export const DATA = {
 "description": "What oluso-shield init looks for in an app. The Python and JavaScript setup commands both read this file.",
 "limits": {
  "files": 5000,
  "bytes": 1000000,
  "entries": 50000,
  "listed": 2000000,
  "depth": 64,
  "mounts": 64,
  "includes": 10
 },
 "skip_dirs": [
  "node_modules",
  "bower_components",
  "jspm_packages",
  "vendor",
  "site-packages",
  "dist",
  "build",
  "out",
  "coverage",
  "migrations",
  "__pycache__",
  "venv",
  "env",
  "test",
  "tests",
  "__tests__",
  "__mocks__",
  "spec",
  "specs",
  "e2e",
  "cypress",
  "fixtures",
  "storybook-static",
  "wp-admin",
  "wp-includes"
 ],
 "source_ext": [
  ".js",
  ".mjs",
  ".cjs",
  ".jsx",
  ".ts",
  ".mts",
  ".cts",
  ".tsx",
  ".py"
 ],
 "skip_files": [
  ".test.",
  ".spec.",
  ".stories.",
  ".min.js",
  ".d.ts",
  ".config."
 ],
 "python_dep_files": [
  "requirements.txt",
  "requirements.in",
  "pyproject.toml",
  "Pipfile",
  "setup.py",
  "setup.cfg"
 ],
 "frameworks": [
  {
   "id": "nextjs",
   "name": "Next.js",
   "js": [
    "next"
   ],
   "docs": "https://github.com/bluman1/oluso/blob/main/clients/js/docs/platforms.md#vercel-and-nextjs"
  },
  {
   "id": "express",
   "name": "Express",
   "js": [
    "express"
   ],
   "docs": "https://github.com/bluman1/oluso/blob/main/clients/js/README.md#express"
  },
  {
   "id": "fastify",
   "name": "Fastify",
   "js": [
    "fastify"
   ],
   "docs": "https://github.com/bluman1/oluso/blob/main/clients/js/README.md#fastify"
  },
  {
   "id": "hono",
   "name": "Hono",
   "js": [
    "hono"
   ],
   "docs": "https://github.com/bluman1/oluso/blob/main/clients/js/docs/platforms.md#fetch-handlers"
  },
  {
   "id": "django",
   "name": "Django",
   "py": [
    "django"
   ],
   "files": [
    "manage.py"
   ],
   "docs": "https://github.com/bluman1/oluso/blob/main/docs/adapters.md#django"
  },
  {
   "id": "fastapi",
   "name": "FastAPI",
   "py": [
    "fastapi"
   ],
   "docs": "https://github.com/bluman1/oluso/blob/main/docs/adapters.md#asgi"
  },
  {
   "id": "flask",
   "name": "Flask",
   "py": [
    "flask"
   ],
   "docs": "https://github.com/bluman1/oluso/blob/main/docs/adapters.md#wsgi"
  },
  {
   "id": "starlette",
   "name": "Starlette",
   "py": [
    "starlette"
   ],
   "unless": [
    "fastapi"
   ],
   "docs": "https://github.com/bluman1/oluso/blob/main/docs/adapters.md#asgi"
  },
  {
   "id": "wordpress",
   "name": "WordPress",
   "part": "wordpress",
   "files": [
    "wp-login.php",
    "wp-config.php",
    "wp-config-sample.php",
    "wp-settings.php",
    "wp-cli.yml",
    "class-wc-checkout.php"
   ],
   "dirs": [
    "wp-content"
   ],
   "docs": "https://github.com/bluman1/oluso/blob/main/clients/wordpress/README.md"
  },
  {
   "id": "woocommerce",
   "name": "WooCommerce",
   "part": "woocommerce",
   "files": [
    "class-wc-checkout.php"
   ],
   "docs": "https://github.com/bluman1/oluso/blob/main/clients/wordpress/README.md"
  }
 ],
 "hosting": [
  {
   "id": "cloudflare-workers",
   "name": "Cloudflare Workers",
   "files": [
    "wrangler.toml",
    "wrangler.json",
    "wrangler.jsonc"
   ],
   "docs": "https://github.com/bluman1/oluso/blob/main/clients/js/docs/platforms.md#cloudflare-workers"
  },
  {
   "id": "vercel",
   "name": "Vercel",
   "files": [
    "vercel.json"
   ],
   "dirs": [
    ".vercel"
   ],
   "docs": "https://github.com/bluman1/oluso/blob/main/clients/js/docs/platforms.md#vercel-and-nextjs"
  },
  {
   "id": "netlify",
   "name": "Netlify",
   "files": [
    "netlify.toml"
   ],
   "docs": "https://github.com/bluman1/oluso/blob/main/clients/js/docs/platforms.md#netlify"
  }
 ],
 "payments": [
  {
   "id": "stripe",
   "name": "Stripe",
   "js": [
    "stripe"
   ],
   "py": [
    "stripe"
   ]
  },
  {
   "id": "paypal",
   "name": "PayPal",
   "js": [
    "@paypal/checkout-server-sdk",
    "@paypal/paypal-server-sdk"
   ],
   "py": [
    "paypalrestsdk",
    "paypal-server-sdk"
   ]
  },
  {
   "id": "braintree",
   "name": "Braintree",
   "js": [
    "braintree"
   ],
   "py": [
    "braintree"
   ]
  },
  {
   "id": "adyen",
   "name": "Adyen",
   "js": [
    "@adyen/api-library"
   ],
   "py": [
    "adyen"
   ]
  },
  {
   "id": "square",
   "name": "Square",
   "js": [
    "square"
   ],
   "py": [
    "squareup"
   ]
  },
  {
   "id": "razorpay",
   "name": "Razorpay",
   "js": [
    "razorpay"
   ],
   "py": [
    "razorpay"
   ]
  },
  {
   "id": "mollie",
   "name": "Mollie",
   "js": [
    "@mollie/api-client"
   ],
   "py": [
    "mollie-api-python"
   ]
  },
  {
   "id": "paddle",
   "name": "Paddle",
   "js": [
    "@paddle/paddle-node-sdk"
   ],
   "py": [
    "paddle-python-sdk"
   ]
  },
  {
   "id": "lemonsqueezy",
   "name": "Lemon Squeezy",
   "js": [
    "@lemonsqueezy/lemonsqueezy.js"
   ]
  },
  {
   "id": "paystack",
   "name": "Paystack",
   "js": [
    "paystack",
    "@paystack/paystack-sdk"
   ],
   "py": [
    "paystackapi"
   ]
  },
  {
   "id": "flutterwave",
   "name": "Flutterwave",
   "js": [
    "flutterwave-node-v3"
   ],
   "py": [
    "rave-python"
   ]
  }
 ],
 "messaging": [
  {
   "id": "twilio",
   "name": "Twilio",
   "js": [
    "twilio"
   ],
   "py": [
    "twilio"
   ]
  },
  {
   "id": "vonage",
   "name": "Vonage",
   "js": [
    "@vonage/server-sdk"
   ],
   "py": [
    "vonage"
   ]
  },
  {
   "id": "messagebird",
   "name": "MessageBird",
   "js": [
    "messagebird"
   ],
   "py": [
    "messagebird"
   ]
  },
  {
   "id": "plivo",
   "name": "Plivo",
   "js": [
    "plivo"
   ],
   "py": [
    "plivo"
   ]
  },
  {
   "id": "sinch",
   "name": "Sinch",
   "js": [
    "@sinch/sdk-core"
   ],
   "py": [
    "sinch"
   ]
  },
  {
   "id": "africastalking",
   "name": "Africa's Talking",
   "js": [
    "africastalking"
   ],
   "py": [
    "africastalking"
   ]
  }
 ],
 "sessions": [
  {
   "id": "next-auth",
   "js": [
    "next-auth"
   ],
   "cookies": [
    "next-auth.session-token",
    "__Secure-next-auth.session-token",
    "authjs.session-token",
    "__Secure-authjs.session-token"
   ]
  },
  {
   "id": "authjs",
   "js": [
    "@auth/core",
    "@auth/express",
    "@auth/sveltekit"
   ],
   "cookies": [
    "authjs.session-token",
    "__Secure-authjs.session-token"
   ]
  },
  {
   "id": "better-auth",
   "js": [
    "better-auth"
   ],
   "cookies": [
    "better-auth.session_token",
    "__Secure-better-auth.session_token"
   ]
  },
  {
   "id": "clerk",
   "js": [
    "@clerk/nextjs",
    "@clerk/express",
    "@clerk/clerk-sdk-node",
    "@clerk/backend"
   ],
   "cookies": [
    "__session"
   ]
  },
  {
   "id": "lucia",
   "js": [
    "lucia"
   ],
   "cookies": [
    "auth_session"
   ]
  },
  {
   "id": "express-session",
   "js": [
    "express-session"
   ],
   "cookies": [
    "connect.sid"
   ]
  },
  {
   "id": "cookie-session",
   "js": [
    "cookie-session"
   ],
   "cookies": [
    "session"
   ]
  },
  {
   "id": "@fastify/session",
   "js": [
    "@fastify/session"
   ],
   "cookies": [
    "sessionId"
   ]
  },
  {
   "id": "@fastify/secure-session",
   "js": [
    "@fastify/secure-session"
   ],
   "cookies": [
    "session"
   ]
  },
  {
   "id": "django",
   "py": [
    "django"
   ],
   "cookies": [
    "sessionid"
   ]
  },
  {
   "id": "flask",
   "py": [
    "flask"
   ],
   "cookies": [
    "session"
   ]
  },
  {
   "id": "wordpress",
   "framework": "wordpress",
   "cookies": [
    "wordpress_logged_in_*"
   ]
  },
  {
   "id": "woocommerce",
   "framework": "woocommerce",
   "cookies": [
    "wp_woocommerce_session_*"
   ]
  }
 ],
 "default_session_keys": [
  "sessionid"
 ],
 "uses": [
  {
   "id": "webhook",
   "part": "webhook",
   "any": [
    [
     "webhook"
    ],
    [
     "webhooks"
    ],
    [
     "ipn"
    ]
   ],
   "not_resource": true,
   "none": [
    "endpoint",
    "endpoints",
    "subscription",
    "subscriptions",
    "log",
    "logs",
    "delivery",
    "deliveries",
    "secret",
    "secrets",
    "settings",
    "config",
    "admin",
    "test",
    "regenerate",
    "manage",
    "list"
   ]
  },
  {
   "id": "redeem",
   "part": "redeem",
   "any": [
    [
     "redeem"
    ],
    [
     "coupon"
    ],
    [
     "coupons"
    ],
    [
     "voucher"
    ],
    [
     "vouchers"
    ],
    [
     "promo"
    ],
    [
     "promocode"
    ],
    [
     "promocodes"
    ],
    [
     "giftcard"
    ],
    [
     "giftcards"
    ]
   ]
  },
  {
   "id": "password-reset",
   "part": "password_reset",
   "form": true,
   "any": [
    [
     "forgot"
    ],
    [
     "forgotpassword"
    ],
    [
     "resetpassword"
    ],
    [
     "passwordreset"
    ],
    [
     "password",
     "reset"
    ],
    [
     "password",
     "recover"
    ],
    [
     "account",
     "recover"
    ],
    [
     "account",
     "recovery"
    ]
   ]
  },
  {
   "id": "verify-code",
   "part": "codes",
   "slot": "verify",
   "form": true,
   "any": [
    [
     "otp|code|codes|sms|totp|2fa|mfa|phone",
     "verify|verification|check|confirm|validate"
    ],
    [
     "verifyotp"
    ],
    [
     "verifycode"
    ],
    [
     "otpverify"
    ]
   ]
  },
  {
   "id": "send-code",
   "part": "codes",
   "slot": "send",
   "form": true,
   "any": [
    [
     "otp|code|codes|sms|totp|2fa|mfa",
     "send|request|resend|generate|issue"
    ],
    [
     "sendotp"
    ],
    [
     "sendcode"
    ],
    [
     "requestotp"
    ],
    [
     "resendotp"
    ]
   ]
  },
  {
   "id": "verify-email",
   "part": "sign_up_verified",
   "slot": "verify_path",
   "any": [
    [
     "verify|verification|confirm|confirmation|activate",
     "email|mail|account"
    ],
    [
     "verifyemail"
    ],
    [
     "confirmemail"
    ]
   ],
   "none": [
    "domain",
    "domains",
    "dns",
    "phone",
    "sender",
    "senders"
   ]
  },
  {
   "id": "sign-up",
   "part": "sign_up",
   "form": true,
   "any": [
    [
     "signup"
    ],
    [
     "register"
    ],
    [
     "registration"
    ],
    [
     "createaccount"
    ]
   ]
  },
  {
   "id": "sign-in",
   "part": "sign_in",
   "form": true,
   "any": [
    [
     "login"
    ],
    [
     "signin"
    ],
    [
     "logon"
    ],
    [
     "authenticate"
    ],
    [
     "auth|session|sessions",
     "credentials"
    ]
   ]
  },
  {
   "id": "payout-account",
   "part": "payout_account",
   "any": [
    [
     "payout|payouts|withdrawal|withdrawals|bank|banks",
     "account|accounts|method|methods|destination|destinations|details|recipient|recipients"
    ],
    [
     "bankaccount"
    ],
    [
     "bankaccounts"
    ],
    [
     "payoutaccount"
    ],
    [
     "payoutaccounts"
    ],
    [
     "payoutmethod"
    ],
    [
     "payoutmethods"
    ]
   ]
  },
  {
   "id": "payouts",
   "part": "payouts",
   "any": [
    [
     "payout"
    ],
    [
     "payouts"
    ],
    [
     "withdraw"
    ],
    [
     "withdrawal"
    ],
    [
     "withdrawals"
    ],
    [
     "cashout"
    ]
   ]
  },
  {
   "id": "transfers",
   "part": "transfers",
   "any": [
    [
     "transfer"
    ],
    [
     "transfers"
    ],
    [
     "sendmoney"
    ]
   ]
  },
  {
   "id": "checkout",
   "part": "checkout",
   "any": [
    [
     "checkout"
    ],
    [
     "pay"
    ],
    [
     "payment"
    ],
    [
     "payments"
    ],
    [
     "charge"
    ],
    [
     "charges"
    ],
    [
     "purchase"
    ],
    [
     "paymentintent"
    ],
    [
     "paymentintents"
    ]
   ]
  },
  {
   "id": "export",
   "part": "export",
   "any": [
    [
     "export"
    ],
    [
     "exports"
    ]
   ]
  },
  {
   "id": "invites",
   "part": "invites",
   "any": [
    [
     "invite"
    ],
    [
     "invites"
    ],
    [
     "invitation"
    ],
    [
     "invitations"
    ]
   ]
  },
  {
   "id": "subscribe",
   "part": "subscribe",
   "form": true,
   "any": [
    [
     "subscribe"
    ],
    [
     "newsletter"
    ]
   ]
  },
  {
   "id": "contact",
   "part": "contact",
   "form": true,
   "any": [
    [
     "contact"
    ],
    [
     "contactus"
    ],
    [
     "feedback"
    ]
   ]
  },
  {
   "id": "messages",
   "part": "messages",
   "any": [
    [
     "message"
    ],
    [
     "messages"
    ]
   ]
  },
  {
   "id": "reviews",
   "part": "reviews",
   "any": [
    [
     "review"
    ],
    [
     "reviews"
    ],
    [
     "rating"
    ],
    [
     "ratings"
    ]
   ]
  },
  {
   "id": "comment",
   "part": "comment",
   "any": [
    [
     "comment"
    ],
    [
     "comments"
    ]
   ]
  },
  {
   "id": "search",
   "part": "search",
   "any": [
    [
     "search"
    ]
   ]
  }
 ],
 "django_includes": {
  "django.contrib.auth.urls": [
   "login/",
   "password_reset/"
  ],
  "allauth.urls": [
   "login/",
   "signup/",
   "password/reset/",
   "confirm-email/<str:key>/"
  ],
  "allauth.account.urls": [
   "login/",
   "signup/",
   "password/reset/",
   "confirm-email/<str:key>/"
  ],
  "dj_rest_auth.urls": [
   "login/",
   "password/reset/"
  ],
  "dj_rest_auth.registration.urls": [
   "",
   "verify-email/"
  ]
 },
 "nextauth_routes": [
  "/callback/credentials"
 ],
 "wire_docs": "https://github.com/bluman1/oluso#4-wire-it-in",
 "outcomes_docs": "https://github.com/bluman1/oluso#6-tell-oluso-how-each-request-went",
 "templates_docs": "https://github.com/bluman1/oluso/blob/main/docs/templates.md"
};
export const CATALOG = {
 "base": {
  "version": "discovered-1",
  "description": "Written by oluso-shield init from the routes it found in the app. Starts in shadow mode. Check each route's path, and report the outcomes this policy names (the X-Oluso-Outcome header or your adapter's outcome attribute). Then replay your logs with python -m oluso.replay and enforce one route at a time.",
  "mode": "shadow",
  "session_keys": [
   "sessionid"
  ],
  "address_flag_verdict": "challenge",
  "routes": [
   {
    "name": "decoy",
    "path_prefix": "/admin-backup/",
    "decoy": true,
    "description": "A path no real user visits. Link it from nowhere; anyone who asks for it is scanning."
   }
  ],
  "actions": {
   "default": {
    "description": "Every route no other action covers.",
    "challenge_at": 60,
    "block_at": 100,
    "limits": [
     {
      "name": "not-found-surge",
      "by": "all",
      "max": 60,
      "window": 600,
      "outcome": "not_found",
      "verdict": "challenge",
      "min_failure_ratio": 0.5,
      "description": "The whole site answering not found far more than usual."
     }
    ]
   }
  },
  "global_limits": [
   {
    "name": "not-found-spray",
    "by": "ip",
    "max": 20,
    "window": 600,
    "outcome": "not_found",
    "verdict": "challenge",
    "flag_ttl": 3600,
    "description": "One address asking for many pages that don't exist: a scanner."
   },
   {
    "name": "client-not-found-spread",
    "by": "fingerprint_ips",
    "max": 30,
    "window": 3600,
    "outcome": "not_found",
    "verdict": "challenge",
    "min_failure_ratio": 0.3,
    "description": "One client setup missing pages from many addresses, nearly every time: a scanner on rotating proxies."
   },
   {
    "name": "ip-rate",
    "by": "ip",
    "max": 120,
    "window": 60,
    "verdict": "challenge",
    "passable": true,
    "assets_as_one": 5,
    "description": "Requests per minute from one address, with five images, scripts, or other page assets counting as one. Passable, because a carrier or office address carries many people."
   },
   {
    "name": "many-tools",
    "by": "ip",
    "max": 4,
    "window": 3600,
    "distinct": "fingerprint",
    "outcome": "not_found",
    "verdict": "challenge",
    "flag_ttl": 86400,
    "description": "Several different clients missing pages from one address: one machine running several tools."
   },
   {
    "name": "server-error-spray",
    "by": "ip",
    "max": 10,
    "window": 600,
    "outcome": "error",
    "verdict": "challenge",
    "min_failure_ratio": 0.5,
    "description": "One address causing server errors over and over: someone probing for a weak spot."
   },
   {
    "name": "session-clone",
    "by": "session_clients",
    "max": 1,
    "window": 3600,
    "verdict": "challenge",
    "description": "A signed-in session used by two different programs, such as a cookie copied from a browser into a script."
   }
  ]
 },
 "sign_in": {
  "routes": [
   {
    "name": "sign-in",
    "path_prefix": "{{path}}",
    "action": "login",
    "methods": [
     "POST"
    ],
    "description": "Where your sign-in form posts. Change the path to yours."
   }
  ],
  "actions": {
   "login": {
    "description": "Sign-in. Report failure in the response status (401) or with the outcome header when your form re-renders with 200.",
    "challenge_at": 50,
    "block_at": 90,
    "weights": {
     "unread_input": 90
    },
    "limits": [
     {
      "name": "login-ip-failures",
      "by": "ip",
      "max": 10,
      "window": 900,
      "outcome": "failure",
      "verdict": "challenge",
      "description": "Failed sign-ins from one address."
     },
     {
      "name": "login-ip-burst",
      "by": "ip",
      "max": 30,
      "window": 300,
      "verdict": "challenge",
      "flag_ttl": 3600,
      "passable": true,
      "description": "Sign-in attempts from one address, failed or not."
     },
     {
      "name": "login-ip-pace",
      "by": "ip",
      "max": 5,
      "window": 10,
      "verdict": "challenge",
      "passable": true,
      "people_only": true,
      "description": "Requests to sign in from one address within ten seconds: a script, or many people at once. Every POST under the sign-in path counts, so raise max if a sign-in takes several. Passable, and it sets no flag, because an office can trip it."
     },
     {
      "name": "login-session-pace",
      "by": "session",
      "max": 4,
      "window": 10,
      "verdict": "challenge",
      "flag_ttl": 600,
      "passable": true,
      "people_only": true,
      "description": "Requests to sign in from one session within ten seconds, faster than a person retypes a password. Every POST under the sign-in path counts, so raise max if a sign-in takes several."
     },
     {
      "name": "login-accounts-per-ip",
      "by": "ip",
      "max": 10,
      "window": 3600,
      "distinct": "target",
      "outcome": "failure",
      "verdict": "challenge",
      "flag_ttl": 3600,
      "min_failure_ratio": 0.8,
      "description": "One address failing on many different accounts, nearly every account it tries: credential stuffing."
     },
     {
      "name": "login-client-spread",
      "by": "fingerprint_ips",
      "max": 10,
      "window": 3600,
      "outcome": "failure",
      "verdict": "block",
      "flag_ttl": 3600,
      "min_failure_ratio": 0.8,
      "description": "One client setup failing from many addresses, nearly every time: a password spray over proxies."
     },
     {
      "name": "login-account-spread",
      "by": "target_ips",
      "max": 5,
      "window": 3600,
      "outcome": "failure",
      "verdict": "challenge",
      "description": "One account failing from many addresses."
     },
     {
      "name": "login-account-day",
      "by": "target",
      "max": 20,
      "window": 86400,
      "outcome": "failure",
      "verdict": "challenge",
      "description": "One account failing all day."
     },
     {
      "name": "login-surge",
      "by": "all",
      "max": 30,
      "window": 600,
      "outcome": "failure",
      "verdict": "challenge",
      "min_failure_ratio": 0.7,
      "description": "The whole sign-in form failing far more than usual."
     }
    ]
   }
  },
  "keys": {},
  "outcomes": {}
 },
 "password_reset": {
  "routes": [
   {
    "name": "password-reset",
    "path_prefix": "{{path}}",
    "action": "reset",
    "methods": [
     "POST"
    ],
    "description": "Where a reset request posts."
   }
  ],
  "actions": {
   "reset": {
    "description": "Password reset requests, which send an email or a text.",
    "challenge_at": 50,
    "block_at": 90,
    "weights": {
     "unread_input": 90
    },
    "limits": [
     {
      "name": "reset-ip",
      "by": "ip",
      "max": 5,
      "window": 3600,
      "verdict": "challenge",
      "description": "Reset requests from one address."
     },
     {
      "name": "reset-account",
      "by": "target",
      "max": 3,
      "window": 3600,
      "verdict": "challenge",
      "description": "Reset requests for one account."
     },
     {
      "name": "reset-surge",
      "by": "all",
      "max": 30,
      "window": 3600,
      "verdict": "challenge",
      "surge_factor": 5,
      "baseline_windows": 168,
      "description": "Reset requests far above the usual rate."
     }
    ]
   }
  },
  "keys": {},
  "outcomes": {}
 },
 "sign_up": {
  "routes": [
   {
    "name": "sign-up",
    "path_prefix": "{{path}}",
    "action": "signup",
    "methods": [
     "POST"
    ],
    "description": "Where your sign-up form posts."
   }
  ],
  "actions": {
   "signup": {
    "description": "Account creation. Fields that would make the new account an admin are refused.",
    "challenge_at": 50,
    "block_at": 90,
    "weights": {
     "unread_input": 90
    },
    "forbidden_fields": [
     "is_admin",
     "is_staff",
     "is_superuser",
     "role",
     "permissions"
    ],
    "limits": [
     {
      "name": "signup-ip",
      "by": "ip",
      "max": 5,
      "window": 3600,
      "verdict": "challenge",
      "description": "Sign-ups from one address."
     },
     {
      "name": "signup-surge",
      "by": "all",
      "max": 30,
      "window": 3600,
      "verdict": "challenge",
      "surge_factor": 5,
      "baseline_windows": 168,
      "description": "Sign-ups far above the usual rate."
     }
    ]
   }
  },
  "keys": {},
  "outcomes": {}
 },
 "sign_up_verified": {
  "routes": [
   {
    "name": "sign-up",
    "path_prefix": "{{path}}",
    "action": "signup",
    "methods": [
     "POST"
    ],
    "description": "Where your sign-up form posts."
   },
   {
    "name": "verify-email",
    "path_prefix": "{{verify_path}}",
    "action": "verify_email",
    "methods": [
     "GET"
    ],
    "description": "The link in your verification email. Report email_verified when it works."
   }
  ],
  "actions": {
   "verify_email": {
    "description": "Opening a verification link.",
    "limits": []
   },
   "signup": {
    "description": "Account creation. Fields that would make the new account an admin are refused.",
    "challenge_at": 50,
    "block_at": 90,
    "weights": {
     "unread_input": 90
    },
    "forbidden_fields": [
     "is_admin",
     "is_staff",
     "is_superuser",
     "role",
     "permissions"
    ],
    "limits": [
     {
      "name": "signup-ip",
      "by": "ip",
      "max": 5,
      "window": 3600,
      "verdict": "challenge",
      "description": "Sign-ups from one address."
     },
     {
      "name": "signup-surge",
      "by": "all",
      "max": 30,
      "window": 3600,
      "verdict": "challenge",
      "surge_factor": 5,
      "baseline_windows": 168,
      "description": "Sign-ups far above the usual rate."
     },
     {
      "name": "signup-unverified",
      "by": "ip",
      "max": 3,
      "window": 86400,
      "verdict": "challenge",
      "confirmed_by": "email_verified",
      "description": "Sign-ups from one address whose email was never verified: accounts made to farm free trials or credits. A link opened on another device confirms nothing, so keep max above 1."
     }
    ]
   }
  },
  "keys": {},
  "outcomes": {
   "email_verified": "success"
  }
 },
 "codes": {
  "routes": [
   {
    "name": "send-code",
    "path_prefix": "{{send}}",
    "action": "send_code",
    "methods": [
     "POST"
    ],
    "description": "Where your app asks for a sign-in or verification code."
   },
   {
    "name": "verify-code",
    "path_prefix": "{{verify}}",
    "action": "verify_code",
    "methods": [
     "POST"
    ],
    "description": "Where the code is entered."
   }
  ],
  "actions": {
   "send_code": {
    "description": "Sending a code by text. Name the phone number's body field in KEY_FIELDS (phone), and list the destinations you serve in key_values, as in {\"phone_prefix\": [\"44\", \"33\"]}, so texts to anywhere else are refused. 1 covers every country that shares the +1 code; list area codes such as 1212 to serve only some of them.",
    "limits": [
     {
      "name": "code-ip",
      "by": "ip",
      "max": 5,
      "window": 3600,
      "verdict": "challenge",
      "description": "Codes requested from one address."
     },
     {
      "name": "code-number",
      "by": "phone",
      "max": 5,
      "window": 3600,
      "verdict": "challenge",
      "description": "Codes sent to one number: someone flooding one person's phone."
     },
     {
      "name": "code-numbers-per-ip",
      "by": "ip",
      "max": 3,
      "window": 3600,
      "distinct": "phone",
      "verdict": "challenge",
      "flag_ttl": 3600,
      "description": "One address asking for codes to many numbers."
     },
     {
      "name": "code-unverified-ip",
      "by": "ip",
      "max": 3,
      "window": 3600,
      "verdict": "challenge",
      "flag_ttl": 3600,
      "confirmed_by": "code_verified",
      "description": "Codes from one address that are never entered."
     },
     {
      "name": "code-unverified-prefix",
      "by": "phone_prefix",
      "max": 10,
      "window": 3600,
      "verdict": "challenge",
      "passable": true,
      "confirmed_by": "code_verified",
      "min_unconfirmed_ratio": 0.8,
      "description": "Texts to one number range that are almost never entered: SMS pumping, where the range's owner is paid for each text you send. Passable, so pumping can't shut the range for the people in it."
     },
     {
      "name": "code-surge",
      "by": "all",
      "max": 100,
      "window": 3600,
      "verdict": "challenge",
      "surge_factor": 5,
      "baseline_windows": 168,
      "description": "Codes sent far above the usual rate."
     }
    ]
   },
   "verify_code": {
    "description": "Entering a code. Report code_verified when it's right and wrong_code when it isn't.",
    "limits": [
     {
      "name": "verify-number-failures",
      "by": "phone",
      "max": 5,
      "window": 3600,
      "outcome": "wrong_code",
      "verdict": "challenge",
      "description": "Wrong codes for one number."
     },
     {
      "name": "verify-ip-failures",
      "by": "ip",
      "max": 10,
      "window": 3600,
      "outcome": "wrong_code",
      "verdict": "challenge",
      "flag_ttl": 3600,
      "description": "Wrong codes from one address."
     }
    ]
   }
  },
  "keys": {
   "phone": {
    "normalize": "digits",
    "description": "The number a code is sent to, in international format. Only its digits count, so +44 7700 900123 and 447700900123 are one number."
   },
   "phone_prefix": {
    "prefix_of": "phone",
    "digits": 4,
    "description": "The number's first four digits: its country code and, for a +1 number, its area code."
   }
  },
  "outcomes": {
   "code_verified": "success",
   "wrong_code": "failure"
  }
 },
 "checkout": {
  "routes": [
   {
    "name": "checkout",
    "path_prefix": "{{path}}",
    "action": "checkout",
    "methods": [
     "POST"
    ],
    "description": "Where a payment is submitted."
   }
  ],
  "actions": {
   "checkout": {
    "description": "Payments. Report card_declined when the processor declines a card and success when it goes through, with the card's fingerprint from your processor as the card key.",
    "limits": [
     {
      "name": "checkout-session-declines",
      "by": "session",
      "max": 3,
      "window": 3600,
      "outcome": "card_declined",
      "verdict": "challenge",
      "description": "Declined cards in one session."
     },
     {
      "name": "checkout-ip-declines",
      "by": "ip",
      "max": 5,
      "window": 3600,
      "outcome": "card_declined",
      "verdict": "challenge",
      "flag_ttl": 3600,
      "description": "Declined cards from one address."
     },
     {
      "name": "checkout-cards-per-session",
      "by": "session",
      "max": 3,
      "window": 3600,
      "distinct": "card",
      "outcome": "card_declined",
      "verdict": "block",
      "flag_ttl": 3600,
      "description": "Different cards declined in one session: card testing."
     },
     {
      "name": "checkout-cards-per-ip",
      "by": "ip",
      "max": 4,
      "window": 3600,
      "distinct": "card",
      "outcome": "card_declined",
      "verdict": "block",
      "flag_ttl": 3600,
      "description": "Different cards declined from one address."
     },
     {
      "name": "checkout-card-declines",
      "by": "card",
      "max": 3,
      "window": 86400,
      "outcome": "card_declined",
      "verdict": "block",
      "flag_ttl": 86400,
      "description": "One card declined again and again: someone guessing its expiry date or security code."
     },
     {
      "name": "checkout-decline-surge",
      "by": "all",
      "max": 30,
      "window": 600,
      "outcome": "card_declined",
      "verdict": "challenge",
      "min_failure_ratio": 0.5,
      "description": "Payments declined far more than usual across the whole checkout."
     }
    ]
   }
  },
  "keys": {
   "card": {
    "description": "The card fingerprint your payment processor returns."
   }
  },
  "outcomes": {
   "card_declined": "failure"
  }
 },
 "redeem": {
  "routes": [
   {
    "name": "redeem",
    "path_prefix": "{{path}}",
    "action": "redeem",
    "methods": [
     "POST"
    ],
    "description": "Where a coupon, voucher, or gift card code is applied."
   }
  ],
  "actions": {
   "redeem": {
    "description": "Applying a code. Report invalid_code when it doesn't exist. Name the code's body field in KEY_FIELDS (code).",
    "limits": [
     {
      "name": "redeem-ip-invalid",
      "by": "ip",
      "max": 10,
      "window": 3600,
      "outcome": "invalid_code",
      "verdict": "challenge",
      "flag_ttl": 3600,
      "description": "Codes from one address that don't exist."
     },
     {
      "name": "redeem-session-invalid",
      "by": "session",
      "max": 5,
      "window": 3600,
      "outcome": "invalid_code",
      "verdict": "challenge",
      "description": "Codes in one session that don't exist."
     },
     {
      "name": "redeem-client-spread",
      "by": "fingerprint_ips",
      "max": 10,
      "window": 3600,
      "outcome": "invalid_code",
      "verdict": "block",
      "flag_ttl": 3600,
      "min_failure_ratio": 0.8,
      "description": "One client setup trying codes from many addresses, nearly all of them wrong: a code guesser on rotating proxies."
     },
     {
      "name": "redeem-code-tries",
      "by": "code",
      "max": 20,
      "window": 3600,
      "verdict": "challenge",
      "description": "One code tried very often. A code shared online draws many people, so this only challenges."
     },
     {
      "name": "redeem-surge",
      "by": "all",
      "max": 50,
      "window": 600,
      "outcome": "invalid_code",
      "verdict": "challenge",
      "surge_factor": 5,
      "baseline_windows": 144,
      "description": "Wrong codes far above the usual rate."
     }
    ]
   }
  },
  "keys": {
   "code": {
    "description": "The coupon, voucher, or gift card code."
   }
  },
  "outcomes": {
   "invalid_code": "failure"
  }
 },
 "transfers": {
  "routes": [
   {
    "name": "transfers",
    "path_prefix": "{{path}}",
    "action": "transfer",
    "methods": [
     "POST"
    ],
    "description": "Where money moves between accounts or out of one."
   }
  ],
  "actions": {
   "transfer": {
    "description": "Moving money. A burst of the same request in two seconds is a race that tries to spend one balance twice.",
    "limits": [
     {
      "name": "transfer-race",
      "by": "ip",
      "max": 3,
      "window": 2,
      "verdict": "challenge",
      "flag_ttl": 600,
      "description": "Transfers from one address within two seconds."
     },
     {
      "name": "transfer-race-session",
      "by": "session",
      "max": 3,
      "window": 2,
      "verdict": "block",
      "flag_ttl": 600,
      "description": "Transfers from one session within two seconds."
     },
     {
      "name": "transfer-session-day",
      "by": "session",
      "max": 20,
      "window": 86400,
      "verdict": "hold",
      "description": "Transfers from one session in a day."
     }
    ]
   }
  },
  "keys": {},
  "outcomes": {}
 },
 "payouts": {
  "routes": [
   {
    "name": "payouts",
    "path_prefix": "{{path}}",
    "action": "payout",
    "methods": [
     "POST"
    ],
    "description": "Where a seller or user withdraws their balance."
   }
  ],
  "actions": {
   "payout": {
    "description": "Withdrawals. An account needs trust tier 2 (see TRUST_PROVIDER) to withdraw; below it the request is held.",
    "min_trust": 2,
    "below_trust": "hold",
    "limits": [
     {
      "name": "payout-race-session",
      "by": "session",
      "max": 3,
      "window": 2,
      "verdict": "block",
      "flag_ttl": 600,
      "description": "Withdrawals from one session within two seconds."
     },
     {
      "name": "payout-session-day",
      "by": "session",
      "max": 5,
      "window": 86400,
      "verdict": "hold",
      "description": "Withdrawals from one session in a day."
     }
    ]
   }
  },
  "keys": {},
  "outcomes": {}
 },
 "payout_account": {
  "routes": [
   {
    "name": "payout-account",
    "path_prefix": "{{path}}",
    "action": "payout_account",
    "methods": [
     "POST"
    ],
    "description": "Where a bank account or card for payouts is added."
   }
  ],
  "actions": {
   "payout_account": {
    "description": "Adding a place to send money. An account needs trust tier 3 to add one.",
    "min_trust": 3,
    "below_trust": "hold",
    "limits": [
     {
      "name": "payout-account-session",
      "by": "session",
      "max": 3,
      "window": 86400,
      "verdict": "hold",
      "description": "Payout accounts added in one session in a day."
     }
    ]
   }
  },
  "keys": {},
  "outcomes": {}
 },
 "export": {
  "routes": [
   {
    "name": "export",
    "path_prefix": "{{path}}",
    "action": "export",
    "description": "Where a user downloads their data in bulk."
   }
  ],
  "actions": {
   "export": {
    "description": "Bulk downloads of data, which a stolen session uses to take everything at once.",
    "limits": [
     {
      "name": "export-session",
      "by": "session",
      "max": 5,
      "window": 3600,
      "verdict": "challenge",
      "description": "Exports from one session in an hour."
     },
     {
      "name": "export-ip",
      "by": "ip",
      "max": 10,
      "window": 3600,
      "verdict": "challenge",
      "description": "Exports from one address in an hour."
     }
    ]
   }
  },
  "keys": {},
  "outcomes": {}
 },
 "invites": {
  "routes": [
   {
    "name": "invites",
    "path_prefix": "{{path}}",
    "action": "invite",
    "methods": [
     "POST"
    ],
    "description": "Where a user invites someone by email. The email field is the target (TARGET_FIELDS)."
   }
  ],
  "actions": {
   "invite": {
    "description": "Invitations, which spammers use to send mail from your domain.",
    "limits": [
     {
      "name": "invite-session",
      "by": "session",
      "max": 20,
      "window": 3600,
      "distinct": "target",
      "verdict": "challenge",
      "description": "Different people one account invites in an hour."
     },
     {
      "name": "invite-ip",
      "by": "ip",
      "max": 50,
      "window": 3600,
      "distinct": "target",
      "verdict": "challenge",
      "flag_ttl": 3600,
      "description": "Different people invited from one address in an hour."
     }
    ]
   }
  },
  "keys": {},
  "outcomes": {}
 },
 "subscribe": {
  "routes": [
   {
    "name": "subscribe",
    "path_prefix": "{{path}}",
    "action": "subscribe",
    "methods": [
     "POST"
    ],
    "description": "Where someone signs up for your newsletter."
   }
  ],
  "actions": {
   "subscribe": {
    "description": "Newsletter sign-ups, which bots fill with other people's addresses.",
    "limits": [
     {
      "name": "subscribe-ip",
      "by": "ip",
      "max": 3,
      "window": 3600,
      "verdict": "challenge",
      "description": "Sign-ups from one address in an hour."
     },
     {
      "name": "subscribe-surge",
      "by": "all",
      "max": 50,
      "window": 3600,
      "verdict": "challenge",
      "surge_factor": 5,
      "baseline_windows": 168,
      "description": "Sign-ups far above the usual rate."
     }
    ]
   }
  },
  "keys": {},
  "outcomes": {}
 },
 "messages": {
  "routes": [
   {
    "name": "messages",
    "path_prefix": "{{path}}",
    "action": "message",
    "methods": [
     "POST"
    ],
    "description": "Where one user messages another."
   }
  ],
  "actions": {
   "message": {
    "description": "Messages between users. Name the recipient's body field in KEY_FIELDS (recipient).",
    "limits": [
     {
      "name": "message-session",
      "by": "session",
      "max": 20,
      "window": 600,
      "verdict": "challenge",
      "description": "Messages from one session in ten minutes."
     },
     {
      "name": "message-recipients-per-session",
      "by": "session",
      "max": 20,
      "window": 3600,
      "distinct": "recipient",
      "verdict": "challenge",
      "description": "One account messaging many different people."
     },
     {
      "name": "message-recipients-per-ip",
      "by": "ip",
      "max": 40,
      "window": 3600,
      "distinct": "recipient",
      "verdict": "challenge",
      "flag_ttl": 3600,
      "description": "One address messaging many different people."
     }
    ]
   }
  },
  "keys": {
   "recipient": {
    "description": "The user a message is sent to."
   }
  },
  "outcomes": {}
 },
 "reviews": {
  "routes": [
   {
    "name": "reviews",
    "path_prefix": "{{path}}",
    "action": "review",
    "methods": [
     "POST"
    ],
    "description": "Where a review or rating is posted. Put the item's id in the path or an id field."
   }
  ],
  "actions": {
   "review": {
    "description": "Reviews and ratings, which a review farm posts in bulk to lift or sink an item.",
    "limits": [
     {
      "name": "review-items-per-session",
      "by": "session",
      "max": 10,
      "window": 86400,
      "distinct": "object",
      "verdict": "challenge",
      "description": "Different items one account reviews in a day."
     },
     {
      "name": "review-items-per-ip",
      "by": "ip",
      "max": 20,
      "window": 86400,
      "distinct": "object",
      "verdict": "challenge",
      "description": "Different items reviewed from one address in a day."
     }
    ]
   }
  },
  "keys": {},
  "outcomes": {}
 },
 "comment": {
  "routes": [
   {
    "name": "comment",
    "path_prefix": "{{path}}",
    "action": "comment",
    "methods": [
     "POST"
    ],
    "description": "Where a comment is posted."
   }
  ],
  "actions": {
   "comment": {
    "description": "Posting a comment.",
    "limits": [
     {
      "name": "comment-session",
      "by": "session",
      "max": 5,
      "window": 600,
      "verdict": "challenge",
      "description": "Comments from one session in ten minutes."
     },
     {
      "name": "comment-ip",
      "by": "ip",
      "max": 10,
      "window": 600,
      "verdict": "challenge",
      "passable": true,
      "description": "Comments from one address in ten minutes."
     }
    ]
   }
  },
  "keys": {},
  "outcomes": {}
 },
 "contact": {
  "routes": [
   {
    "name": "contact",
    "path_prefix": "{{path}}",
    "action": "contact",
    "methods": [
     "POST"
    ],
    "description": "Where a contact message is posted."
   }
  ],
  "actions": {
   "contact": {
    "description": "Posting a contact message.",
    "limits": [
     {
      "name": "contact-session",
      "by": "session",
      "max": 3,
      "window": 600,
      "verdict": "challenge",
      "description": "Contact messages from one session in ten minutes."
     },
     {
      "name": "contact-ip",
      "by": "ip",
      "max": 3,
      "window": 600,
      "verdict": "challenge",
      "passable": true,
      "description": "Contact messages from one address in ten minutes."
     }
    ]
   }
  },
  "keys": {},
  "outcomes": {}
 },
 "search": {
  "routes": [
   {
    "name": "search",
    "path_prefix": "{{path}}",
    "action": "search",
    "methods": [
     "GET"
    ],
    "description": "Your search."
   }
  ],
  "actions": {
   "search": {
    "description": "Search, which costs more to serve than a page.",
    "limits": [
     {
      "name": "search-ip",
      "by": "ip",
      "max": 60,
      "window": 60,
      "verdict": "challenge",
      "passable": true,
      "description": "Searches per minute from one address."
     },
     {
      "name": "search-session",
      "by": "session",
      "max": 120,
      "window": 600,
      "verdict": "challenge",
      "description": "Searches from one session in ten minutes."
     }
    ]
   }
  },
  "keys": {},
  "outcomes": {}
 },
 "webhook": {
  "routes": [
   {
    "name": "webhook",
    "path_prefix": "{{path}}",
    "action": "webhook",
    "kind": "machine",
    "description": "Calls from another company's servers, such as a payment processor's webhooks. List the networks it calls from in allow_networks."
   }
  ],
  "actions": {
   "webhook": {
    "description": "Calls from other companies' servers.",
    "limits": []
   }
  },
  "keys": {},
  "outcomes": {}
 },
 "wordpress": {
  "routes": [
   {
    "name": "sign-in",
    "path_prefix": "/wp-login.php",
    "action": "login",
    "methods": [
     "POST"
    ],
    "description": "Sign-in, lost password, and registration, which all post here with a different ?action=."
   },
   {
    "name": "comment",
    "path_prefix": "/wp-comments-post.php",
    "action": "comment",
    "methods": [
     "POST"
    ],
    "description": "Where a comment is posted."
   },
   {
    "name": "sign-in-page",
    "path_prefix": "/wp-login.php",
    "action": "default",
    "description": "The sign-in page itself, and the links WordPress emails for a new password."
   },
   {
    "name": "admin-ajax",
    "path_prefix": "/wp-admin/admin-ajax.php",
    "action": "ajax",
    "description": "Calls that themes and plugins make from the pages readers open."
   },
   {
    "name": "save-post-classic",
    "path_prefix": "/wp-admin/post.php",
    "action": "edit",
    "methods": [
     "POST",
     "PUT",
     "PATCH"
    ],
    "cookies": [
     "wordpress_logged_in_*"
    ],
    "description": "Where the editor saves a post in the classic editor. Only for a request with the cookie of someone who is signed in, because an editor may write what counts as an attack from anyone else."
   },
   {
    "name": "admin",
    "path_prefix": "/wp-admin/",
    "action": "default",
    "description": "The dashboard."
   },
   {
    "name": "xmlrpc",
    "path_prefix": "/xmlrpc.php",
    "action": "xmlrpc",
    "description": "The old remote API. Most sites don't need it. If nothing you use calls it, turn it off in your web server."
   },
   {
    "name": "current-user",
    "path_prefix": "/wp-json/wp/v2/users/me",
    "action": "default",
    "description": "Who is signed in, which themes and the editor ask often."
   },
   {
    "name": "user-list",
    "path_prefix": "/wp-json/wp/v2/users",
    "action": "users",
    "description": "The REST API's list of authors, which gives away sign-in names."
   },
   {
    "name": "save-post",
    "path_prefix": "/wp-json/wp/v2/posts",
    "action": "edit",
    "methods": [
     "POST",
     "PUT",
     "PATCH"
    ],
    "cookies": [
     "wordpress_logged_in_*"
    ],
    "description": "Where the editor saves a post. Only for a request with the cookie of someone who is signed in, because an editor may write what counts as an attack from anyone else."
   },
   {
    "name": "save-page",
    "path_prefix": "/wp-json/wp/v2/pages",
    "action": "edit",
    "methods": [
     "POST",
     "PUT",
     "PATCH"
    ],
    "cookies": [
     "wordpress_logged_in_*"
    ],
    "description": "Where the editor saves a page. Only for a request with the cookie of someone who is signed in, because an editor may write what counts as an attack from anyone else."
   },
   {
    "name": "rest-api",
    "path_prefix": "/wp-json/",
    "action": "default",
    "description": "The REST API, which the block editor, embeds, and many plugins call."
   },
   {
    "name": "uploads",
    "path_prefix": "/wp-content/uploads/",
    "action": "default",
    "methods": [
     "GET",
     "HEAD"
    ],
    "description": "Files readers open, such as PDFs. A POST here still counts as scanning, and so does any request for a server script, such as x.php or x.phtml/a.png. Turn PHP off for this folder in your web server."
   },
   {
    "name": "plugin-version",
    "path_prefix": "/{content}/plugins/{plugin}/readme.txt",
    "action": "default",
    "methods": [
     "GET",
     "HEAD"
    ],
    "description": "A plugin's version notes, which readers never open and scanners read to find old versions. {content} stands for wp-content, so that the route doesn't make the path one of the site's own: it still counts as scanning."
   },
   {
    "name": "plugin-changes",
    "path_prefix": "/{content}/plugins/{plugin}/changelog.txt",
    "action": "default",
    "methods": [
     "GET",
     "HEAD"
    ],
    "description": "A plugin's version notes, which readers never open and scanners read to find old versions. {content} stands for wp-content, so that the route doesn't make the path one of the site's own: it still counts as scanning."
   },
   {
    "name": "theme-version",
    "path_prefix": "/{content}/themes/{theme}/readme.txt",
    "action": "default",
    "methods": [
     "GET",
     "HEAD"
    ],
    "description": "A theme's version notes, which readers never open and scanners read to find old versions. {content} stands for wp-content, so that the route doesn't make the path one of the site's own: it still counts as scanning."
   },
   {
    "name": "plugin-scripts",
    "path_prefix": "/wp-content/plugins/{plugin}/{file}.php",
    "action": "site_scripts",
    "methods": [
     "GET",
     "HEAD"
    ],
    "description": "A plugin's PHP files. A page may load a few, and scanners ask for them to find a plugin with a known hole. If a program of yours calls one, such as a scheduled job, add a route for the file before this one."
   },
   {
    "name": "plugin-scripts-2",
    "path_prefix": "/wp-content/plugins/{plugin}/{folder_1}/{file}.php",
    "action": "site_scripts",
    "methods": [
     "GET",
     "HEAD"
    ],
    "description": "The same, for a file 2 levels down."
   },
   {
    "name": "plugin-scripts-3",
    "path_prefix": "/wp-content/plugins/{plugin}/{folder_1}/{folder_2}/{file}.php",
    "action": "site_scripts",
    "methods": [
     "GET",
     "HEAD"
    ],
    "description": "The same, for a file 3 levels down."
   },
   {
    "name": "plugin-scripts-4",
    "path_prefix": "/wp-content/plugins/{plugin}/{folder_1}/{folder_2}/{folder_3}/{file}.php",
    "action": "site_scripts",
    "methods": [
     "GET",
     "HEAD"
    ],
    "description": "The same, for a file 4 levels down."
   },
   {
    "name": "plugin-scripts-5",
    "path_prefix": "/wp-content/plugins/{plugin}/{folder_1}/{folder_2}/{folder_3}/{folder_4}/{file}.php",
    "action": "site_scripts",
    "methods": [
     "GET",
     "HEAD"
    ],
    "description": "The same, for a file 5 levels down."
   },
   {
    "name": "theme-scripts",
    "path_prefix": "/wp-content/themes/{theme}/{file}.php",
    "action": "site_scripts",
    "methods": [
     "GET",
     "HEAD"
    ],
    "description": "A theme's PHP files. A page may load a few, and scanners ask for them to find a theme with a known hole. If a program of yours calls one, such as a scheduled job, add a route for the file before this one."
   },
   {
    "name": "theme-scripts-2",
    "path_prefix": "/wp-content/themes/{theme}/{folder_1}/{file}.php",
    "action": "site_scripts",
    "methods": [
     "GET",
     "HEAD"
    ],
    "description": "The same, for a file 2 levels down."
   },
   {
    "name": "theme-scripts-3",
    "path_prefix": "/wp-content/themes/{theme}/{folder_1}/{folder_2}/{file}.php",
    "action": "site_scripts",
    "methods": [
     "GET",
     "HEAD"
    ],
    "description": "The same, for a file 3 levels down."
   },
   {
    "name": "theme-scripts-4",
    "path_prefix": "/wp-content/themes/{theme}/{folder_1}/{folder_2}/{folder_3}/{file}.php",
    "action": "site_scripts",
    "methods": [
     "GET",
     "HEAD"
    ],
    "description": "The same, for a file 4 levels down."
   },
   {
    "name": "theme-scripts-5",
    "path_prefix": "/wp-content/themes/{theme}/{folder_1}/{folder_2}/{folder_3}/{folder_4}/{file}.php",
    "action": "site_scripts",
    "methods": [
     "GET",
     "HEAD"
    ],
    "description": "The same, for a file 5 levels down."
   },
   {
    "name": "core-php",
    "path_prefix": "/wp-includes/js/{file}.php",
    "action": "site_scripts",
    "methods": [
     "GET",
     "HEAD"
    ],
    "description": "PHP files among WordPress's own scripts. An editor's page loads one."
   },
   {
    "name": "core-php-2",
    "path_prefix": "/wp-includes/js/{folder_1}/{file}.php",
    "action": "site_scripts",
    "methods": [
     "GET",
     "HEAD"
    ],
    "description": "The same, for a file 2 levels down."
   },
   {
    "name": "plugin-files",
    "path_prefix": "/wp-content/plugins/",
    "action": "site_files",
    "methods": [
     "GET",
     "HEAD"
    ],
    "description": "Files that a plugin's pages load in the reader's browser, such as a PDF viewer, a search script, or an animation. A POST here still counts as scanning. If a plugin's pages post to a file of its own, add a route for the file."
   },
   {
    "name": "theme-files",
    "path_prefix": "/wp-content/themes/",
    "action": "site_files",
    "methods": [
     "GET",
     "HEAD"
    ],
    "description": "Files that a theme's pages load in the reader's browser, such as a PDF viewer, a search script, or an animation. A POST here still counts as scanning. If a plugin's pages post to a file of its own, add a route for the file."
   },
   {
    "name": "core-scripts",
    "path_prefix": "/wp-includes/js/",
    "action": "site_files",
    "methods": [
     "GET",
     "HEAD"
    ],
    "description": "Files that WordPress's own scripts load. The rest of /wp-includes/ still counts as scanning, except page assets."
   },
   {
    "name": "current-user-index",
    "path_prefix": "/index.php/wp-json/wp/v2/users/me",
    "action": "default",
    "description": "current-user, on a site whose permalinks start with /index.php/."
   },
   {
    "name": "user-list-index",
    "path_prefix": "/index.php/wp-json/wp/v2/users",
    "action": "users",
    "description": "user-list, on a site whose permalinks start with /index.php/."
   },
   {
    "name": "save-post-index",
    "path_prefix": "/index.php/wp-json/wp/v2/posts",
    "action": "edit",
    "methods": [
     "POST",
     "PUT",
     "PATCH"
    ],
    "cookies": [
     "wordpress_logged_in_*"
    ],
    "description": "save-post, on a site whose permalinks start with /index.php/."
   },
   {
    "name": "save-page-index",
    "path_prefix": "/index.php/wp-json/wp/v2/pages",
    "action": "edit",
    "methods": [
     "POST",
     "PUT",
     "PATCH"
    ],
    "cookies": [
     "wordpress_logged_in_*"
    ],
    "description": "save-page, on a site whose permalinks start with /index.php/."
   },
   {
    "name": "rest-api-index",
    "path_prefix": "/index.php/wp-json/",
    "action": "default",
    "description": "rest-api, on a site whose permalinks start with /index.php/."
   },
   {
    "name": "rest-sign-in-guess",
    "path_prefix": "/wp-json/",
    "action": "login",
    "methods": [
     "POST"
    ],
    "path_ends": [
     "login",
     "log-in",
     "log_in",
     "logon",
     "signin",
     "sign-in",
     "sign_in",
     "login_check",
     "wp-login.php",
     "callback/credentials"
    ],
    "description": "Sign-ins that a plugin or theme adds to the REST API, known by how their path ends."
   },
   {
    "name": "rest-session-guess",
    "path_prefix": "/wp-json/",
    "action": "login",
    "methods": [
     "POST"
    ],
    "path_ends": [
     "token",
     "auth",
     "authenticate",
     "session",
     "sessions"
    ],
    "fields": [
     "password",
     "passwd",
     "pwd",
     "pass"
    ],
    "description": "The same, at a path that ends in a word with other uses too, such as /wp-json/jwt-auth/v1/token. Only a request that carries a password counts."
   },
   {
    "name": "rest-sign-in-guess-index",
    "path_prefix": "/index.php/wp-json/",
    "action": "login",
    "methods": [
     "POST"
    ],
    "path_ends": [
     "login",
     "log-in",
     "log_in",
     "logon",
     "signin",
     "sign-in",
     "sign_in",
     "login_check",
     "wp-login.php",
     "callback/credentials"
    ],
    "description": "rest-sign-in-guess, on a site whose permalinks start with /index.php/."
   },
   {
    "name": "rest-session-guess-index",
    "path_prefix": "/index.php/wp-json/",
    "action": "login",
    "methods": [
     "POST"
    ],
    "path_ends": [
     "token",
     "auth",
     "authenticate",
     "session",
     "sessions"
    ],
    "fields": [
     "password",
     "passwd",
     "pwd",
     "pass"
    ],
    "description": "rest-session-guess, on a site whose permalinks start with /index.php/."
   },
   {
    "name": "sign-in-guess",
    "path_prefix": "/",
    "path_ends": [
     "login",
     "log-in",
     "log_in",
     "logon",
     "signin",
     "sign-in",
     "sign_in",
     "login_check",
     "wp-login.php",
     "callback/credentials"
    ],
    "action": "login",
    "methods": [
     "POST"
    ],
    "description": "Sign-in forms Oluso knows by how their path ends, in any folder, with or without an extension such as .php. Once sign-in has your path, delete this route, or keep only the endings your app uses."
   },
   {
    "name": "session-guess",
    "path_prefix": "/",
    "path_ends": [
     "/auth",
     "api/auth",
     "/session",
     "api/session",
     "/sessions",
     "api/sessions",
     "auth/sessions",
     "/token",
     "api/token",
     "auth/token",
     "oauth/token",
     "oauth2/token",
     "connect/token",
     "openid-connect/token",
     "administrator/index.php",
     "/authenticate",
     "api/authenticate",
     "auth/authenticate",
     "user/authenticate",
     "users/authenticate",
     "auth/local",
     "login/*",
     "log-in/*",
     "log_in/*",
     "logon/*",
     "signin/*",
     "sign-in/*",
     "sign_in/*"
    ],
    "fields": [
     "password",
     "passwd",
     "pwd",
     "pass"
    ],
    "action": "login",
    "methods": [
     "POST"
    ],
    "description": "Sign-ins at paths that end in a word with other uses too, in any folder, or that go on after a word for signing in. Only a request that carries a password counts, so restoring a session or refreshing a token doesn't."
   },
   {
    "name": "unread-sign-in-guess",
    "path_prefix": "/",
    "path_ends": [
     "/authenticate",
     "api/authenticate",
     "auth/authenticate",
     "user/authenticate",
     "users/authenticate",
     "auth/local",
     "login/*",
     "log-in/*",
     "log_in/*",
     "logon/*",
     "signin/*",
     "sign-in/*",
     "sign_in/*"
    ],
    "unread": true,
    "action": "login",
    "methods": [
     "POST"
    ],
    "description": "Posts in any folder to the paths of session-guess that mean signing in and little else, with a body Oluso can't read. It could hold a password, so it counts as a sign-in. Delete this route when you delete session-guess."
   },
   {
    "name": "unread-guess",
    "path_prefix": "/",
    "path_ends": [
     "/auth",
     "api/auth",
     "/session",
     "api/session",
     "/sessions",
     "api/sessions",
     "auth/sessions",
     "/token",
     "api/token",
     "auth/token",
     "oauth/token",
     "oauth2/token",
     "connect/token",
     "openid-connect/token",
     "administrator/index.php"
    ],
    "unread": true,
    "action": "unread_session",
    "methods": [
     "POST"
    ],
    "description": "Posts to the other paths of session-guess with a body Oluso can't read, so it can't tell whether there's a password in it. Delete this route when you delete session-guess."
   }
  ],
  "actions": {
   "login": {
    "description": "Sign-in, lost password, and registration. WordPress shows the form again with a 200 when a sign-in fails, so report failure with the outcome, as the WordPress plugin does. Outside the plugin, set TARGET_FIELDS to log, user_login, username, and email.",
    "challenge_at": 50,
    "block_at": 90,
    "weights": {
     "unread_input": 50
    },
    "limits": [
     {
      "name": "login-ip-failures",
      "by": "ip",
      "max": 10,
      "window": 900,
      "outcome": "failure",
      "verdict": "challenge",
      "description": "Failed sign-ins from one address."
     },
     {
      "name": "login-ip-burst",
      "by": "ip",
      "max": 30,
      "window": 300,
      "verdict": "challenge",
      "flag_ttl": 3600,
      "passable": true,
      "description": "Sign-in attempts from one address, failed or not."
     },
     {
      "name": "login-ip-pace",
      "by": "ip",
      "max": 5,
      "window": 10,
      "verdict": "challenge",
      "passable": true,
      "people_only": true,
      "description": "Requests to sign in from one address within ten seconds: a script, or many people at once. Every POST under the sign-in path counts, so raise max if a sign-in takes several. Passable, and it sets no flag, because an office can trip it."
     },
     {
      "name": "login-session-pace",
      "by": "session",
      "max": 4,
      "window": 10,
      "verdict": "challenge",
      "flag_ttl": 600,
      "passable": true,
      "people_only": true,
      "description": "Requests to sign in from one session within ten seconds, faster than a person retypes a password. Every POST under the sign-in path counts, so raise max if a sign-in takes several."
     },
     {
      "name": "login-accounts-per-ip",
      "by": "ip",
      "max": 10,
      "window": 3600,
      "distinct": "target",
      "outcome": "failure",
      "verdict": "challenge",
      "flag_ttl": 3600,
      "min_failure_ratio": 0.8,
      "description": "One address failing on many different accounts, nearly every account it tries: credential stuffing."
     },
     {
      "name": "login-client-spread",
      "by": "fingerprint_ips",
      "max": 10,
      "window": 3600,
      "outcome": "failure",
      "verdict": "block",
      "flag_ttl": 3600,
      "min_failure_ratio": 0.8,
      "description": "One client setup failing from many addresses, nearly every time: a password spray over proxies."
     },
     {
      "name": "login-account-spread",
      "by": "target_ips",
      "max": 5,
      "window": 3600,
      "outcome": "failure",
      "verdict": "challenge",
      "description": "One account failing from many addresses."
     },
     {
      "name": "login-account-day",
      "by": "target",
      "max": 20,
      "window": 86400,
      "outcome": "failure",
      "verdict": "challenge",
      "description": "One account failing all day."
     },
     {
      "name": "login-surge",
      "by": "all",
      "max": 30,
      "window": 600,
      "outcome": "failure",
      "verdict": "challenge",
      "min_failure_ratio": 0.7,
      "description": "The whole sign-in form failing far more than usual."
     },
     {
      "name": "login-names-per-ip",
      "by": "ip",
      "max": 60,
      "window": 3600,
      "distinct": "target",
      "verdict": "challenge",
      "passable": true,
      "description": "One address naming many accounts, whatever the answer: reset emails sent to a list of names, sign-ups in bulk, or stuffing that nothing reports as failed. Passable, because an office shares an address."
     },
     {
      "name": "login-account-hour",
      "by": "target",
      "max": 15,
      "window": 3600,
      "verdict": "challenge",
      "passable": true,
      "description": "Sign-ins and reset emails for one account in an hour: someone flooding one person's inbox. Passable, so the owner still gets in."
     }
    ],
    "forbidden_fields": [
     "wp_capabilities",
     "wp_user_level"
    ]
   },
   "comment": {
    "description": "Posting a comment.",
    "limits": [
     {
      "name": "comment-session",
      "by": "session",
      "max": 5,
      "window": 600,
      "verdict": "challenge",
      "description": "Comments from one session in ten minutes."
     },
     {
      "name": "comment-ip",
      "by": "ip",
      "max": 10,
      "window": 600,
      "verdict": "challenge",
      "passable": true,
      "description": "Comments from one address in ten minutes."
     }
    ]
   },
   "ajax": {
    "description": "Calls from themes and plugins. A page can make many, so there's no limit of its own. A page builder saves a whole page in one call, with more fields than Oluso reads, so that counts for little here.",
    "weights": {
     "unread_input": 5
    },
    "limits": []
   },
   "edit": {
    "description": "Saving a post or page, for a request that names the cookie of someone who is signed in. A post about SQL holds SQL, and a page with an embed holds a script, so those count for little here. Nothing says that the cookie is real, so a link to a local address still blocks the save; see edit_verified. A route with this action needs cookies, as save-post has. For a custom post type, copy that route.",
    "weights": {
     "sql_injection": 20,
     "command_injection": 20,
     "injection_probe": 10,
     "sql_probe": 0,
     "internal_url_mention": 0
    },
    "limits": [
     {
      "name": "edit-ip-refused",
      "by": "ip",
      "max": 20,
      "window": 600,
      "outcome": "failure",
      "verdict": "challenge",
      "description": "Saves from one address that WordPress refuses: someone with a made-up cookie. An editor who is signed out while a page is open sends one a minute."
     }
    ]
   },
   "edit_verified": {
    "description": "Saving what an editor writes, once WordPress says that the sign-in is real and that the person can write posts. The WordPress plugin asks, and names this action for posts, pages, patterns, templates, products, and the classic editor's autosaves. A guide to a router may link to 192.168.1.1 here. Don't give this action to a route, because a route can't tell a real sign-in from a made-up one.",
    "weights": {
     "sql_injection": 20,
     "command_injection": 20,
     "injection_probe": 10,
     "sql_probe": 0,
     "internal_url_mention": 0,
     "single_label_url": 0,
     "ip_literal_url": 0,
     "open_redirector": 0,
     "unread_input": 5
    },
    "disabled": [
     "internal_url",
     "script_injection"
    ],
    "limits": []
   },
   "site_files": {
    "description": "Files of plugins, themes, and WordPress itself that aren't PHP, and PHP files deeper than the routes for them reach.",
    "limits": [
     {
      "name": "site-files-missing",
      "by": "ip",
      "max": 10,
      "window": 3600,
      "distinct": "path",
      "outcome": "not_found",
      "verdict": "challenge",
      "flag_ttl": 3600,
      "min_failure_ratio": 0.8,
      "passable": true,
      "description": "Different files that don't exist, asked for from one address, and hardly any that do: someone guessing which plugins the site has. Passable, because a page can point at missing files too."
     }
    ]
   },
   "site_scripts": {
    "description": "PHP files of plugins, themes, and WordPress itself. A reader's browser may load a few. One oddity is enough for a challenge here, such as a script's user agent or a missing header. A stray quote in a search, a double slash in a theme's link, and Tor each count for less than that.",
    "challenge_at": 25,
    "weights": {
     "sql_probe": 20,
     "path_variant": 20,
     "tor": 20
    },
    "limits": [
     {
      "name": "site-scripts-missing",
      "by": "ip",
      "max": 5,
      "window": 3600,
      "distinct": "path",
      "outcome": "not_found",
      "verdict": "challenge",
      "flag_ttl": 3600,
      "passable": true,
      "description": "Different PHP files that don't exist, asked for from one address: someone guessing which plugins the site has. Passable, because an office shares an address."
     },
     {
      "name": "site-scripts-walked",
      "by": "ip",
      "max": 10,
      "window": 3600,
      "distinct": "path",
      "verdict": "challenge",
      "passable": true,
      "description": "Different PHP files asked for from one address, whatever the site answered. Every reader loads the same few, so a shared address doesn't add up. Passable, in case your pages load more."
     }
    ]
   },
   "page_password": {
    "description": "Opening a page that has a password, which posts to /wp-login.php?action=postpass. Its visitors share one password and have no account, so a class can open it together. The path can't tell it from a sign-in, so the WordPress plugin names this action.",
    "limits": [
     {
      "name": "page-password-ip",
      "by": "ip",
      "max": 60,
      "window": 300,
      "verdict": "challenge",
      "passable": true,
      "description": "Tries from one address in five minutes. Passable, and it sets no flag, because a school shares an address."
     }
    ]
   },
   "mixed_form": {
    "description": "A request that is two things at once: a WooCommerce sign-in, reset, or registration form together with a saved card, a comment, or a REST call, or a REST call named with ?rest_route= at the address of another page. WordPress may act on both, and each has limits that the other's action lacks. No page sends one, so it's refused. The WordPress plugin names this action.",
    "challenge_at": 0,
    "block_at": 0,
    "limits": []
   },
   "xmlrpc": {
    "description": "XML-RPC, which attackers use to guess passwords and to send pingbacks at other sites. Its callers are programs, and no program solves a challenge, so each limit stops them.",
    "limits": [
     {
      "name": "xmlrpc-ip-failures",
      "by": "ip",
      "max": 10,
      "window": 3600,
      "outcome": "failure",
      "verdict": "challenge",
      "description": "Failed sign-ins over XML-RPC from one address."
     },
     {
      "name": "xmlrpc-ip-rate",
      "by": "ip",
      "max": 60,
      "window": 300,
      "verdict": "challenge",
      "description": "Calls from one address in five minutes."
     },
     {
      "name": "xmlrpc-failure-surge",
      "by": "all",
      "max": 30,
      "window": 600,
      "outcome": "failure",
      "verdict": "challenge",
      "min_failure_ratio": 0.7,
      "description": "XML-RPC sign-ins failing far more than usual, from many addresses."
     },
     {
      "name": "xmlrpc-surge",
      "by": "all",
      "max": 300,
      "window": 600,
      "verdict": "challenge",
      "surge_factor": 5,
      "baseline_windows": 144,
      "description": "Calls far above the usual rate: a pingback flood that uses your site against another."
     }
    ]
   },
   "users": {
    "description": "Reading author records. The editor reads a few, and a script that collects sign-in names walks their numbers or the list's pages. A single page of the list looks like anyone's, so to hide it, turn it off in WordPress for visitors who aren't signed in.",
    "limits": [
     {
      "name": "users-refused",
      "by": "ip",
      "max": 5,
      "window": 3600,
      "distinct": "path",
      "outcome": "failure",
      "verdict": "challenge",
      "description": "Different author records one address may not read."
     },
     {
      "name": "users-missing",
      "by": "ip",
      "max": 5,
      "window": 3600,
      "distinct": "path",
      "outcome": "not_found",
      "verdict": "challenge",
      "description": "Different author records that don't exist, asked for from one address."
     },
     {
      "name": "users-read",
      "by": "ip",
      "max": 30,
      "window": 600,
      "distinct": "path",
      "verdict": "challenge",
      "passable": true,
      "description": "Different author records read from one address in ten minutes. Passable, because a newsroom shares an address."
     },
     {
      "name": "users-rate",
      "by": "ip",
      "max": 100,
      "window": 600,
      "verdict": "challenge",
      "passable": true,
      "description": "Requests for authors from one address in ten minutes, whatever they name. A script that walks the list with ?page= or ?include= stays on one path."
     }
    ]
   },
   "unread_session": {
    "description": "Posts to a session or token path with a body Oluso can't read, so a password in it can't be seen.",
    "limits": [
     {
      "name": "unread-session-ip-failures",
      "by": "ip",
      "max": 10,
      "window": 900,
      "outcome": "failure",
      "verdict": "challenge",
      "description": "Posts refused at session and token paths, from one address, with a body Oluso can't read: someone guessing passwords and hiding them."
     },
     {
      "name": "unread-session-ip-rate",
      "by": "ip",
      "max": 600,
      "window": 900,
      "verdict": "challenge",
      "description": "Posts to session and token paths from one address with a body Oluso can't read, refused or not. Raise max if many people behind one address save big sessions."
     },
     {
      "name": "unread-session-client-spread",
      "by": "fingerprint",
      "max": 10,
      "window": 900,
      "distinct": "ip",
      "min_distinct": 10,
      "outcome": "failure",
      "verdict": "challenge",
      "min_failure_ratio": 0.8,
      "description": "One client setup refused at session and token paths from many addresses, nearly every time, with bodies Oluso can't read: a password spray over proxies."
     },
     {
      "name": "unread-session-surge",
      "by": "all",
      "max": 30,
      "window": 600,
      "outcome": "failure",
      "verdict": "challenge",
      "min_failure_ratio": 0.7,
      "description": "Posts with a body Oluso can't read, refused at session and token paths far more than usual, from any address."
     }
    ]
   }
  },
  "keys": {},
  "outcomes": {
   "sign_in_failed": "failure"
  },
  "global_limits": [
   {
    "name": "session-clone",
    "by": "session_clients",
    "max": 2,
    "window": 3600,
    "verdict": "challenge",
    "passable": true,
    "description": "A signed-in session used by three different programs, such as a cookie copied from a browser into scripts. The second is WordPress itself: Site Health and the file editor call the site with the signed-in person's cookies. Passable, because a designer who previews phones in a browser's developer tools changes programs too. A script can't open the puzzle."
   },
   {
    "name": "session-clone-many",
    "by": "session_clients",
    "max": 12,
    "window": 3600,
    "verdict": "block",
    "description": "A signed-in session used by more programs than a browser's developer tools offer devices: a copied cookie sent from many tools, or from one that keeps changing its name. A solved puzzle doesn't lift this. It lifts by itself once the past hour holds 12 or fewer."
   },
   {
    "name": "sign-in-failures-ip",
    "by": "ip",
    "max": 10,
    "window": 900,
    "outcome": "sign_in_failed",
    "verdict": "challenge",
    "passable": true,
    "description": "Failed sign-ins from one address where no route expects one, such as admin-ajax.php. Passable, because an office can share the address."
   },
   {
    "name": "sign-in-failures-ip-many",
    "by": "ip",
    "max": 30,
    "window": 3600,
    "outcome": "sign_in_failed",
    "verdict": "challenge",
    "flag_ttl": 3600,
    "min_failure_ratio": 0.5,
    "description": "The same, past what a shared address sees, when little else comes from it."
   },
   {
    "name": "sign-in-failures-spread",
    "by": "fingerprint_ips",
    "max": 10,
    "window": 3600,
    "outcome": "sign_in_failed",
    "verdict": "challenge",
    "flag_ttl": 3600,
    "min_failure_ratio": 0.8,
    "description": "One client setup failing to sign in from many addresses, nearly every time: a password spray over proxies."
   }
  ]
 },
 "woocommerce": {
  "routes": [
   {
    "name": "save-card",
    "path_prefix": "/my-account/add-payment-method/",
    "action": "save_card",
    "methods": [
     "POST"
    ],
    "description": "Where a shopper saves a card. Your processor checks each one, so card testers use it like a checkout."
   },
   {
    "name": "store-lost-password",
    "path_prefix": "/my-account/lost-password/",
    "action": "login",
    "methods": [
     "POST"
    ],
    "description": "Where a shopper asks for a new password."
   },
   {
    "name": "store-account-pages",
    "path_prefix": "/my-account/{page}",
    "action": "default",
    "methods": [
     "POST"
    ],
    "description": "What a signed-in shopper changes, such as an address, and what plugins add, such as a form that takes a photo."
   },
   {
    "name": "store-account",
    "path_prefix": "/my-account/",
    "action": "login",
    "methods": [
     "POST"
    ],
    "description": "Where shoppers sign in and register. Change it, and the routes under it, if your account page has another address."
   },
   {
    "name": "checkout-block",
    "path_prefix": "/wp-json/wc/store/v1/checkout",
    "action": "checkout",
    "description": "Where the checkout block submits a payment."
   },
   {
    "name": "checkout-block-old",
    "path_prefix": "/wp-json/wc/store/checkout",
    "action": "checkout",
    "description": "Where the checkout block submits a payment, without a version."
   },
   {
    "name": "cart-batch",
    "path_prefix": "/wp-json/wc/store/v1/batch",
    "action": "batch",
    "description": "The cart block's changes. One request can hold 25 calls, and each can be a payment."
   },
   {
    "name": "cart-batch-old",
    "path_prefix": "/wp-json/wc/store/batch",
    "action": "batch",
    "description": "The same, without a version. One request can hold 25 calls, and each can be a payment."
   },
   {
    "name": "rest-batch",
    "path_prefix": "/wp-json/batch/v1",
    "action": "batch",
    "description": "WordPress's own batches, which the editor sends. One request can hold 25 calls, and each can be a payment."
   },
   {
    "name": "checkout",
    "path_prefix": "/checkout/",
    "action": "checkout",
    "methods": [
     "POST"
    ],
    "description": "The checkout page without its script, and the page for paying an existing order. Change it if your checkout page has another address."
   },
   {
    "name": "checkout-block-index",
    "path_prefix": "/index.php/wp-json/wc/store/v1/checkout",
    "action": "checkout",
    "description": "checkout-block, on a site whose permalinks start with /index.php/."
   },
   {
    "name": "checkout-block-old-index",
    "path_prefix": "/index.php/wp-json/wc/store/checkout",
    "action": "checkout",
    "description": "checkout-block-old, on a site whose permalinks start with /index.php/."
   },
   {
    "name": "cart-batch-index",
    "path_prefix": "/index.php/wp-json/wc/store/v1/batch",
    "action": "batch",
    "description": "cart-batch, on a site whose permalinks start with /index.php/."
   },
   {
    "name": "cart-batch-old-index",
    "path_prefix": "/index.php/wp-json/wc/store/batch",
    "action": "batch",
    "description": "cart-batch-old, on a site whose permalinks start with /index.php/."
   },
   {
    "name": "rest-batch-index",
    "path_prefix": "/index.php/wp-json/batch/v1",
    "action": "batch",
    "description": "rest-batch, on a site whose permalinks start with /index.php/."
   }
  ],
  "actions": {
   "checkout": {
    "description": "Payments. The WordPress plugin reports card_declined when the shopper's own request fails to pay. The limits on declines are in global_limits.",
    "limits": [
     {
      "name": "checkout-decline-surge",
      "by": "all",
      "max": 30,
      "window": 600,
      "outcome": "card_declined",
      "verdict": "challenge",
      "min_failure_ratio": 0.5,
      "description": "Payments declined far more than usual across the whole checkout."
     }
    ]
   },
   "batch": {
    "description": "Many REST calls in one request. The plugin reports one declined card for all of them, and the cart block and the editor never pay in a batch, so these limits stop a card tester sooner than the ones in global_limits.",
    "limits": [
     {
      "name": "batch-ip-declines",
      "by": "ip",
      "max": 1,
      "window": 3600,
      "outcome": "card_declined",
      "verdict": "challenge",
      "flag_ttl": 3600,
      "passable": true,
      "description": "A batch with a declined card from one address. Passable, because many shoppers can share an address."
     },
     {
      "name": "batch-ip-declines-many",
      "by": "ip",
      "max": 4,
      "window": 3600,
      "outcome": "card_declined",
      "verdict": "challenge",
      "flag_ttl": 3600,
      "description": "Batch after batch with a declined card from one address: as many as 100 cards."
     },
     {
      "name": "batch-session-declines",
      "by": "session",
      "max": 3,
      "window": 3600,
      "outcome": "card_declined",
      "verdict": "block",
      "flag_ttl": 3600,
      "description": "Batches with a declined card in one session."
     }
    ]
   },
   "save_card": {
    "description": "Saving a card to an account. Nothing reports a declined one, so every try counts. The WordPress plugin names this action wherever the form posts.",
    "limits": [
     {
      "name": "save-card-session",
      "by": "session",
      "max": 5,
      "window": 3600,
      "verdict": "challenge",
      "description": "Cards saved in one session in an hour."
     },
     {
      "name": "save-card-ip",
      "by": "ip",
      "max": 15,
      "window": 3600,
      "verdict": "challenge",
      "passable": true,
      "description": "Cards saved from one address in an hour. Passable, because many people can share an address."
     }
    ]
   }
  },
  "keys": {
   "card": {
    "description": "The card fingerprint your payment processor returns."
   }
  },
  "outcomes": {
   "card_declined": "failure"
  },
  "global_limits": [
   {
    "name": "declines-session",
    "by": "session",
    "max": 3,
    "window": 3600,
    "outcome": "card_declined",
    "verdict": "challenge",
    "passable": true,
    "description": "Declined cards in one session. Passable, because a shopper's own card can fail a few times."
   },
   {
    "name": "declines-session-many",
    "by": "session",
    "max": 8,
    "window": 3600,
    "outcome": "card_declined",
    "verdict": "block",
    "flag_ttl": 3600,
    "description": "Declined cards in one session, past what a shopper tries: card testing."
   },
   {
    "name": "declines-ip",
    "by": "ip",
    "max": 5,
    "window": 3600,
    "outcome": "card_declined",
    "verdict": "challenge",
    "passable": true,
    "description": "Declined cards from one address. Passable, because many shoppers can share an address."
   },
   {
    "name": "declines-ip-many",
    "by": "ip",
    "max": 20,
    "window": 3600,
    "outcome": "card_declined",
    "verdict": "challenge",
    "flag_ttl": 3600,
    "description": "Declined cards from one address, past what a shared one sees."
   },
   {
    "name": "declines-card",
    "by": "card",
    "max": 3,
    "window": 86400,
    "outcome": "card_declined",
    "verdict": "block",
    "flag_ttl": 86400,
    "description": "One card declined again and again: someone guessing its expiry date or security code."
   }
  ]
 }
};
export const TEMPLATES = [
 [
  "basic",
  "Any small site: sign-in, sign-up, and a contact form.",
  {
   "version": "basic-template-1",
   "description": "For any small site with sign-in, sign-up, and a contact form. Starts in shadow mode. Change each route's path to yours, set session_keys to the cookie your framework uses for sessions, and report the outcomes this policy names (the X-Oluso-Outcome header or your adapter's outcome attribute). Then replay your logs with python -m oluso.replay and enforce one route at a time.",
   "mode": "shadow",
   "session_keys": [
    "sessionid"
   ],
   "address_flag_verdict": "challenge",
   "routes": [
    {
     "name": "sign-in",
     "path_prefix": "/login",
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Where your sign-in form posts. Change the path to yours."
    },
    {
     "name": "password-reset",
     "path_prefix": "/password-reset",
     "action": "reset",
     "methods": [
      "POST"
     ],
     "description": "Where a reset request posts."
    },
    {
     "name": "sign-up",
     "path_prefix": "/signup",
     "action": "signup",
     "methods": [
      "POST"
     ],
     "description": "Where your sign-up form posts."
    },
    {
     "name": "contact",
     "path_prefix": "/contact",
     "action": "contact",
     "methods": [
      "POST"
     ],
     "description": "Where a contact message is posted."
    },
    {
     "name": "decoy",
     "path_prefix": "/admin-backup/",
     "decoy": true,
     "description": "A path no real user visits. Link it from nowhere; anyone who asks for it is scanning."
    },
    {
     "name": "sign-in-guess",
     "path_prefix": "/",
     "path_ends": [
      "login",
      "log-in",
      "log_in",
      "logon",
      "signin",
      "sign-in",
      "sign_in",
      "login_check",
      "wp-login.php",
      "callback/credentials"
     ],
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Sign-in forms Oluso knows by how their path ends, in any folder, with or without an extension such as .php. Once sign-in has your path, delete this route, or keep only the endings your app uses."
    },
    {
     "name": "session-guess",
     "path_prefix": "/",
     "path_ends": [
      "/auth",
      "api/auth",
      "/session",
      "api/session",
      "/sessions",
      "api/sessions",
      "auth/sessions",
      "/token",
      "api/token",
      "auth/token",
      "oauth/token",
      "oauth2/token",
      "connect/token",
      "openid-connect/token",
      "administrator/index.php",
      "/authenticate",
      "api/authenticate",
      "auth/authenticate",
      "user/authenticate",
      "users/authenticate",
      "auth/local",
      "login/*",
      "log-in/*",
      "log_in/*",
      "logon/*",
      "signin/*",
      "sign-in/*",
      "sign_in/*"
     ],
     "fields": [
      "password",
      "passwd",
      "pwd",
      "pass"
     ],
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Sign-ins at paths that end in a word with other uses too, in any folder, or that go on after a word for signing in. Only a request that carries a password counts, so restoring a session or refreshing a token doesn't."
    },
    {
     "name": "unread-sign-in-guess",
     "path_prefix": "/",
     "path_ends": [
      "/authenticate",
      "api/authenticate",
      "auth/authenticate",
      "user/authenticate",
      "users/authenticate",
      "auth/local",
      "login/*",
      "log-in/*",
      "log_in/*",
      "logon/*",
      "signin/*",
      "sign-in/*",
      "sign_in/*"
     ],
     "unread": true,
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Posts in any folder to the paths of session-guess that mean signing in and little else, with a body Oluso can't read. It could hold a password, so it counts as a sign-in. Delete this route when you delete session-guess."
    },
    {
     "name": "unread-guess",
     "path_prefix": "/",
     "path_ends": [
      "/auth",
      "api/auth",
      "/session",
      "api/session",
      "/sessions",
      "api/sessions",
      "auth/sessions",
      "/token",
      "api/token",
      "auth/token",
      "oauth/token",
      "oauth2/token",
      "connect/token",
      "openid-connect/token",
      "administrator/index.php"
     ],
     "unread": true,
     "action": "unread_session",
     "methods": [
      "POST"
     ],
     "description": "Posts to the other paths of session-guess with a body Oluso can't read, so it can't tell whether there's a password in it. Delete this route when you delete session-guess."
    }
   ],
   "actions": {
    "default": {
     "description": "Every route no other action covers.",
     "challenge_at": 60,
     "block_at": 100,
     "limits": [
      {
       "name": "not-found-surge",
       "by": "all",
       "max": 60,
       "window": 600,
       "outcome": "not_found",
       "verdict": "challenge",
       "min_failure_ratio": 0.5,
       "description": "The whole site answering not found far more than usual."
      }
     ]
    },
    "login": {
     "description": "Sign-in. Report failure in the response status (401) or with the outcome header when your form re-renders with 200.",
     "challenge_at": 50,
     "block_at": 90,
     "weights": {
      "unread_input": 90
     },
     "limits": [
      {
       "name": "login-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 900,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "Failed sign-ins from one address."
      },
      {
       "name": "login-ip-burst",
       "by": "ip",
       "max": 30,
       "window": 300,
       "verdict": "challenge",
       "flag_ttl": 3600,
       "passable": true,
       "description": "Sign-in attempts from one address, failed or not."
      },
      {
       "name": "login-ip-pace",
       "by": "ip",
       "max": 5,
       "window": 10,
       "verdict": "challenge",
       "passable": true,
       "people_only": true,
       "description": "Requests to sign in from one address within ten seconds: a script, or many people at once. Every POST under the sign-in path counts, so raise max if a sign-in takes several. Passable, and it sets no flag, because an office can trip it."
      },
      {
       "name": "login-session-pace",
       "by": "session",
       "max": 4,
       "window": 10,
       "verdict": "challenge",
       "flag_ttl": 600,
       "passable": true,
       "people_only": true,
       "description": "Requests to sign in from one session within ten seconds, faster than a person retypes a password. Every POST under the sign-in path counts, so raise max if a sign-in takes several."
      },
      {
       "name": "login-accounts-per-ip",
       "by": "ip",
       "max": 10,
       "window": 3600,
       "distinct": "target",
       "outcome": "failure",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "min_failure_ratio": 0.8,
       "description": "One address failing on many different accounts, nearly every account it tries: credential stuffing."
      },
      {
       "name": "login-client-spread",
       "by": "fingerprint_ips",
       "max": 10,
       "window": 3600,
       "outcome": "failure",
       "verdict": "block",
       "flag_ttl": 3600,
       "min_failure_ratio": 0.8,
       "description": "One client setup failing from many addresses, nearly every time: a password spray over proxies."
      },
      {
       "name": "login-account-spread",
       "by": "target_ips",
       "max": 5,
       "window": 3600,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "One account failing from many addresses."
      },
      {
       "name": "login-account-day",
       "by": "target",
       "max": 20,
       "window": 86400,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "One account failing all day."
      },
      {
       "name": "login-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.7,
       "description": "The whole sign-in form failing far more than usual."
      }
     ]
    },
    "reset": {
     "description": "Password reset requests, which send an email or a text.",
     "challenge_at": 50,
     "block_at": 90,
     "weights": {
      "unread_input": 90
     },
     "limits": [
      {
       "name": "reset-ip",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Reset requests from one address."
      },
      {
       "name": "reset-account",
       "by": "target",
       "max": 3,
       "window": 3600,
       "verdict": "challenge",
       "description": "Reset requests for one account."
      },
      {
       "name": "reset-surge",
       "by": "all",
       "max": 30,
       "window": 3600,
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 168,
       "description": "Reset requests far above the usual rate."
      }
     ]
    },
    "signup": {
     "description": "Account creation. Fields that would make the new account an admin are refused.",
     "challenge_at": 50,
     "block_at": 90,
     "weights": {
      "unread_input": 90
     },
     "forbidden_fields": [
      "is_admin",
      "is_staff",
      "is_superuser",
      "role",
      "permissions"
     ],
     "limits": [
      {
       "name": "signup-ip",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Sign-ups from one address."
      },
      {
       "name": "signup-surge",
       "by": "all",
       "max": 30,
       "window": 3600,
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 168,
       "description": "Sign-ups far above the usual rate."
      }
     ]
    },
    "contact": {
     "description": "Posting a contact message.",
     "limits": [
      {
       "name": "contact-session",
       "by": "session",
       "max": 3,
       "window": 600,
       "verdict": "challenge",
       "description": "Contact messages from one session in ten minutes."
      },
      {
       "name": "contact-ip",
       "by": "ip",
       "max": 3,
       "window": 600,
       "verdict": "challenge",
       "passable": true,
       "description": "Contact messages from one address in ten minutes."
      }
     ]
    },
    "unread_session": {
     "description": "Posts to a session or token path with a body Oluso can't read, so a password in it can't be seen.",
     "limits": [
      {
       "name": "unread-session-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 900,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "Posts refused at session and token paths, from one address, with a body Oluso can't read: someone guessing passwords and hiding them."
      },
      {
       "name": "unread-session-ip-rate",
       "by": "ip",
       "max": 600,
       "window": 900,
       "verdict": "challenge",
       "description": "Posts to session and token paths from one address with a body Oluso can't read, refused or not. Raise max if many people behind one address save big sessions."
      },
      {
       "name": "unread-session-client-spread",
       "by": "fingerprint",
       "max": 10,
       "window": 900,
       "distinct": "ip",
       "min_distinct": 10,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.8,
       "description": "One client setup refused at session and token paths from many addresses, nearly every time, with bodies Oluso can't read: a password spray over proxies."
      },
      {
       "name": "unread-session-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.7,
       "description": "Posts with a body Oluso can't read, refused at session and token paths far more than usual, from any address."
      }
     ]
    }
   },
   "global_limits": [
    {
     "name": "not-found-spray",
     "by": "ip",
     "max": 20,
     "window": 600,
     "outcome": "not_found",
     "verdict": "challenge",
     "flag_ttl": 3600,
     "description": "One address asking for many pages that don't exist: a scanner."
    },
    {
     "name": "client-not-found-spread",
     "by": "fingerprint_ips",
     "max": 30,
     "window": 3600,
     "outcome": "not_found",
     "verdict": "challenge",
     "min_failure_ratio": 0.3,
     "description": "One client setup missing pages from many addresses, nearly every time: a scanner on rotating proxies."
    },
    {
     "name": "ip-rate",
     "by": "ip",
     "max": 120,
     "window": 60,
     "verdict": "challenge",
     "passable": true,
     "assets_as_one": 5,
     "description": "Requests per minute from one address, with five images, scripts, or other page assets counting as one. Passable, because a carrier or office address carries many people."
    },
    {
     "name": "many-tools",
     "by": "ip",
     "max": 4,
     "window": 3600,
     "distinct": "fingerprint",
     "outcome": "not_found",
     "verdict": "challenge",
     "flag_ttl": 86400,
     "description": "Several different clients missing pages from one address: one machine running several tools."
    },
    {
     "name": "server-error-spray",
     "by": "ip",
     "max": 10,
     "window": 600,
     "outcome": "error",
     "verdict": "challenge",
     "min_failure_ratio": 0.5,
     "description": "One address causing server errors over and over: someone probing for a weak spot."
    },
    {
     "name": "session-clone",
     "by": "session_clients",
     "max": 1,
     "window": 3600,
     "verdict": "challenge",
     "description": "A signed-in session used by two different programs, such as a cookie copied from a browser into a script."
    }
   ]
  }
 ],
 [
  "store",
  "Online stores: card testing, coupon guessing, scraping, and limited stock.",
  {
   "version": "store-template-1",
   "description": "For an online store: card testing at checkout, coupon and gift card guessing, catalog scraping, held stock, and review spam. Starts in shadow mode. Change each route's path to yours, set session_keys to the cookie your framework uses for sessions, and report the outcomes this policy names (the X-Oluso-Outcome header or your adapter's outcome attribute). Then replay your logs with python -m oluso.replay and enforce one route at a time.",
   "mode": "shadow",
   "session_keys": [
    "sessionid"
   ],
   "address_flag_verdict": "challenge",
   "routes": [
    {
     "name": "sign-in",
     "path_prefix": "/login",
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Where your sign-in form posts. Change the path to yours."
    },
    {
     "name": "password-reset",
     "path_prefix": "/password-reset",
     "action": "reset",
     "methods": [
      "POST"
     ],
     "description": "Where a reset request posts."
    },
    {
     "name": "sign-up",
     "path_prefix": "/signup",
     "action": "signup",
     "methods": [
      "POST"
     ],
     "description": "Where your sign-up form posts."
    },
    {
     "name": "send-code",
     "path_prefix": "/codes/send",
     "action": "send_code",
     "methods": [
      "POST"
     ],
     "description": "Where your app asks for a sign-in or verification code."
    },
    {
     "name": "verify-code",
     "path_prefix": "/codes/verify",
     "action": "verify_code",
     "methods": [
      "POST"
     ],
     "description": "Where the code is entered."
    },
    {
     "name": "checkout",
     "path_prefix": "/checkout",
     "action": "checkout",
     "methods": [
      "POST"
     ],
     "description": "Where a payment is submitted."
    },
    {
     "name": "redeem",
     "path_prefix": "/redeem",
     "action": "redeem",
     "methods": [
      "POST"
     ],
     "description": "Where a coupon, voucher, or gift card code is applied."
    },
    {
     "name": "reserve",
     "path_prefix": "/reserve",
     "action": "reserve",
     "methods": [
      "POST"
     ],
     "description": "Where a limited item is held before payment."
    },
    {
     "name": "browse",
     "path_prefix": "/products/",
     "action": "browse",
     "methods": [
      "GET"
     ],
     "description": "Your product pages."
    },
    {
     "name": "search",
     "path_prefix": "/search",
     "action": "search",
     "methods": [
      "GET"
     ],
     "description": "Your search."
    },
    {
     "name": "reviews",
     "path_prefix": "/reviews",
     "action": "review",
     "methods": [
      "POST"
     ],
     "description": "Where a review or rating is posted. Put the item's id in the path or an id field."
    },
    {
     "name": "decoy",
     "path_prefix": "/admin-backup/",
     "decoy": true,
     "description": "A path no real user visits. Link it from nowhere; anyone who asks for it is scanning."
    },
    {
     "name": "sign-in-guess",
     "path_prefix": "/",
     "path_ends": [
      "login",
      "log-in",
      "log_in",
      "logon",
      "signin",
      "sign-in",
      "sign_in",
      "login_check",
      "wp-login.php",
      "callback/credentials"
     ],
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Sign-in forms Oluso knows by how their path ends, in any folder, with or without an extension such as .php. Once sign-in has your path, delete this route, or keep only the endings your app uses."
    },
    {
     "name": "session-guess",
     "path_prefix": "/",
     "path_ends": [
      "/auth",
      "api/auth",
      "/session",
      "api/session",
      "/sessions",
      "api/sessions",
      "auth/sessions",
      "/token",
      "api/token",
      "auth/token",
      "oauth/token",
      "oauth2/token",
      "connect/token",
      "openid-connect/token",
      "administrator/index.php",
      "/authenticate",
      "api/authenticate",
      "auth/authenticate",
      "user/authenticate",
      "users/authenticate",
      "auth/local",
      "login/*",
      "log-in/*",
      "log_in/*",
      "logon/*",
      "signin/*",
      "sign-in/*",
      "sign_in/*"
     ],
     "fields": [
      "password",
      "passwd",
      "pwd",
      "pass"
     ],
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Sign-ins at paths that end in a word with other uses too, in any folder, or that go on after a word for signing in. Only a request that carries a password counts, so restoring a session or refreshing a token doesn't."
    },
    {
     "name": "unread-sign-in-guess",
     "path_prefix": "/",
     "path_ends": [
      "/authenticate",
      "api/authenticate",
      "auth/authenticate",
      "user/authenticate",
      "users/authenticate",
      "auth/local",
      "login/*",
      "log-in/*",
      "log_in/*",
      "logon/*",
      "signin/*",
      "sign-in/*",
      "sign_in/*"
     ],
     "unread": true,
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Posts in any folder to the paths of session-guess that mean signing in and little else, with a body Oluso can't read. It could hold a password, so it counts as a sign-in. Delete this route when you delete session-guess."
    },
    {
     "name": "unread-guess",
     "path_prefix": "/",
     "path_ends": [
      "/auth",
      "api/auth",
      "/session",
      "api/session",
      "/sessions",
      "api/sessions",
      "auth/sessions",
      "/token",
      "api/token",
      "auth/token",
      "oauth/token",
      "oauth2/token",
      "connect/token",
      "openid-connect/token",
      "administrator/index.php"
     ],
     "unread": true,
     "action": "unread_session",
     "methods": [
      "POST"
     ],
     "description": "Posts to the other paths of session-guess with a body Oluso can't read, so it can't tell whether there's a password in it. Delete this route when you delete session-guess."
    }
   ],
   "actions": {
    "default": {
     "description": "Every route no other action covers.",
     "challenge_at": 60,
     "block_at": 100,
     "limits": [
      {
       "name": "not-found-surge",
       "by": "all",
       "max": 60,
       "window": 600,
       "outcome": "not_found",
       "verdict": "challenge",
       "min_failure_ratio": 0.5,
       "description": "The whole site answering not found far more than usual."
      }
     ]
    },
    "login": {
     "description": "Sign-in. Report failure in the response status (401) or with the outcome header when your form re-renders with 200.",
     "challenge_at": 50,
     "block_at": 90,
     "weights": {
      "unread_input": 90
     },
     "limits": [
      {
       "name": "login-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 900,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "Failed sign-ins from one address."
      },
      {
       "name": "login-ip-burst",
       "by": "ip",
       "max": 30,
       "window": 300,
       "verdict": "challenge",
       "flag_ttl": 3600,
       "passable": true,
       "description": "Sign-in attempts from one address, failed or not."
      },
      {
       "name": "login-ip-pace",
       "by": "ip",
       "max": 5,
       "window": 10,
       "verdict": "challenge",
       "passable": true,
       "people_only": true,
       "description": "Requests to sign in from one address within ten seconds: a script, or many people at once. Every POST under the sign-in path counts, so raise max if a sign-in takes several. Passable, and it sets no flag, because an office can trip it."
      },
      {
       "name": "login-session-pace",
       "by": "session",
       "max": 4,
       "window": 10,
       "verdict": "challenge",
       "flag_ttl": 600,
       "passable": true,
       "people_only": true,
       "description": "Requests to sign in from one session within ten seconds, faster than a person retypes a password. Every POST under the sign-in path counts, so raise max if a sign-in takes several."
      },
      {
       "name": "login-accounts-per-ip",
       "by": "ip",
       "max": 10,
       "window": 3600,
       "distinct": "target",
       "outcome": "failure",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "min_failure_ratio": 0.8,
       "description": "One address failing on many different accounts, nearly every account it tries: credential stuffing."
      },
      {
       "name": "login-client-spread",
       "by": "fingerprint_ips",
       "max": 10,
       "window": 3600,
       "outcome": "failure",
       "verdict": "block",
       "flag_ttl": 3600,
       "min_failure_ratio": 0.8,
       "description": "One client setup failing from many addresses, nearly every time: a password spray over proxies."
      },
      {
       "name": "login-account-spread",
       "by": "target_ips",
       "max": 5,
       "window": 3600,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "One account failing from many addresses."
      },
      {
       "name": "login-account-day",
       "by": "target",
       "max": 20,
       "window": 86400,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "One account failing all day."
      },
      {
       "name": "login-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.7,
       "description": "The whole sign-in form failing far more than usual."
      }
     ]
    },
    "reset": {
     "description": "Password reset requests, which send an email or a text.",
     "challenge_at": 50,
     "block_at": 90,
     "weights": {
      "unread_input": 90
     },
     "limits": [
      {
       "name": "reset-ip",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Reset requests from one address."
      },
      {
       "name": "reset-account",
       "by": "target",
       "max": 3,
       "window": 3600,
       "verdict": "challenge",
       "description": "Reset requests for one account."
      },
      {
       "name": "reset-surge",
       "by": "all",
       "max": 30,
       "window": 3600,
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 168,
       "description": "Reset requests far above the usual rate."
      }
     ]
    },
    "signup": {
     "description": "Account creation. Fields that would make the new account an admin are refused.",
     "challenge_at": 50,
     "block_at": 90,
     "weights": {
      "unread_input": 90
     },
     "forbidden_fields": [
      "is_admin",
      "is_staff",
      "is_superuser",
      "role",
      "permissions"
     ],
     "limits": [
      {
       "name": "signup-ip",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Sign-ups from one address."
      },
      {
       "name": "signup-surge",
       "by": "all",
       "max": 30,
       "window": 3600,
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 168,
       "description": "Sign-ups far above the usual rate."
      }
     ]
    },
    "send_code": {
     "description": "Sending a code by text. Name the phone number's body field in KEY_FIELDS (phone), and list the destinations you serve in key_values, as in {\"phone_prefix\": [\"44\", \"33\"]}, so texts to anywhere else are refused. 1 covers every country that shares the +1 code; list area codes such as 1212 to serve only some of them.",
     "limits": [
      {
       "name": "code-ip",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Codes requested from one address."
      },
      {
       "name": "code-number",
       "by": "phone",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Codes sent to one number: someone flooding one person's phone."
      },
      {
       "name": "code-numbers-per-ip",
       "by": "ip",
       "max": 3,
       "window": 3600,
       "distinct": "phone",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "description": "One address asking for codes to many numbers."
      },
      {
       "name": "code-unverified-ip",
       "by": "ip",
       "max": 3,
       "window": 3600,
       "verdict": "challenge",
       "flag_ttl": 3600,
       "confirmed_by": "code_verified",
       "description": "Codes from one address that are never entered."
      },
      {
       "name": "code-unverified-prefix",
       "by": "phone_prefix",
       "max": 10,
       "window": 3600,
       "verdict": "challenge",
       "passable": true,
       "confirmed_by": "code_verified",
       "min_unconfirmed_ratio": 0.8,
       "description": "Texts to one number range that are almost never entered: SMS pumping, where the range's owner is paid for each text you send. Passable, so pumping can't shut the range for the people in it."
      },
      {
       "name": "code-surge",
       "by": "all",
       "max": 100,
       "window": 3600,
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 168,
       "description": "Codes sent far above the usual rate."
      }
     ]
    },
    "verify_code": {
     "description": "Entering a code. Report code_verified when it's right and wrong_code when it isn't.",
     "limits": [
      {
       "name": "verify-number-failures",
       "by": "phone",
       "max": 5,
       "window": 3600,
       "outcome": "wrong_code",
       "verdict": "challenge",
       "description": "Wrong codes for one number."
      },
      {
       "name": "verify-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 3600,
       "outcome": "wrong_code",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "description": "Wrong codes from one address."
      }
     ]
    },
    "checkout": {
     "description": "Payments. Report card_declined when the processor declines a card and purchased when it goes through, with the card's fingerprint from your processor as the card key.",
     "limits": [
      {
       "name": "checkout-session-declines",
       "by": "session",
       "max": 3,
       "window": 3600,
       "outcome": "card_declined",
       "verdict": "challenge",
       "description": "Declined cards in one session."
      },
      {
       "name": "checkout-ip-declines",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "outcome": "card_declined",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "description": "Declined cards from one address."
      },
      {
       "name": "checkout-cards-per-session",
       "by": "session",
       "max": 3,
       "window": 3600,
       "distinct": "card",
       "outcome": "card_declined",
       "verdict": "block",
       "flag_ttl": 3600,
       "description": "Different cards declined in one session: card testing."
      },
      {
       "name": "checkout-cards-per-ip",
       "by": "ip",
       "max": 4,
       "window": 3600,
       "distinct": "card",
       "outcome": "card_declined",
       "verdict": "block",
       "flag_ttl": 3600,
       "description": "Different cards declined from one address."
      },
      {
       "name": "checkout-card-declines",
       "by": "card",
       "max": 3,
       "window": 86400,
       "outcome": "card_declined",
       "verdict": "block",
       "flag_ttl": 86400,
       "description": "One card declined again and again: someone guessing its expiry date or security code."
      },
      {
       "name": "checkout-decline-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "card_declined",
       "verdict": "challenge",
       "min_failure_ratio": 0.5,
       "description": "Payments declined far more than usual across the whole checkout."
      }
     ]
    },
    "redeem": {
     "description": "Applying a code. Report invalid_code when it doesn't exist. Name the code's body field in KEY_FIELDS (code).",
     "limits": [
      {
       "name": "redeem-ip-invalid",
       "by": "ip",
       "max": 10,
       "window": 3600,
       "outcome": "invalid_code",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "description": "Codes from one address that don't exist."
      },
      {
       "name": "redeem-session-invalid",
       "by": "session",
       "max": 5,
       "window": 3600,
       "outcome": "invalid_code",
       "verdict": "challenge",
       "description": "Codes in one session that don't exist."
      },
      {
       "name": "redeem-client-spread",
       "by": "fingerprint_ips",
       "max": 10,
       "window": 3600,
       "outcome": "invalid_code",
       "verdict": "block",
       "flag_ttl": 3600,
       "min_failure_ratio": 0.8,
       "description": "One client setup trying codes from many addresses, nearly all of them wrong: a code guesser on rotating proxies."
      },
      {
       "name": "redeem-code-tries",
       "by": "code",
       "max": 20,
       "window": 3600,
       "verdict": "challenge",
       "description": "One code tried very often. A code shared online draws many people, so this only challenges."
      },
      {
       "name": "redeem-surge",
       "by": "all",
       "max": 50,
       "window": 600,
       "outcome": "invalid_code",
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 144,
       "description": "Wrong codes far above the usual rate."
      }
     ]
    },
    "reserve": {
     "description": "Holding a limited item. Each hold counts once, and each purchased outcome from the same session or address confirms one. Raise max if one purchase covers many holds.",
     "limits": [
      {
       "name": "reserve-session-unbought",
       "by": "session",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "confirmed_by": "purchased",
       "description": "Holds in one session that never became a purchased limited item."
      },
      {
       "name": "reserve-ip-unbought",
       "by": "ip",
       "max": 15,
       "window": 3600,
       "verdict": "challenge",
       "flag_ttl": 3600,
       "confirmed_by": "purchased",
       "description": "Holds from one address that never became a purchase."
      },
      {
       "name": "reserve-surge",
       "by": "all",
       "max": 200,
       "window": 600,
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 144,
       "description": "Holds far above the usual rate."
      }
     ]
    },
    "browse": {
     "description": "Reading product. Pages count by path, so names in the address (/blue-shirt) count as well as numbers.",
     "limits": [
      {
       "name": "browse-pages-per-ip",
       "by": "ip",
       "max": 300,
       "window": 600,
       "distinct": "path",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "passable": true,
       "description": "Different product pages read from one address in ten minutes. Passable, since many people can share an address."
      },
      {
       "name": "browse-pages-per-session",
       "by": "session",
       "max": 500,
       "window": 3600,
       "distinct": "path",
       "verdict": "challenge",
       "description": "Different product pages read in one session in an hour: a signed-in scraper that changes address."
      }
     ]
    },
    "search": {
     "description": "Search, which costs more to serve than a page.",
     "limits": [
      {
       "name": "search-ip",
       "by": "ip",
       "max": 60,
       "window": 60,
       "verdict": "challenge",
       "passable": true,
       "description": "Searches per minute from one address."
      },
      {
       "name": "search-session",
       "by": "session",
       "max": 120,
       "window": 600,
       "verdict": "challenge",
       "description": "Searches from one session in ten minutes."
      }
     ]
    },
    "review": {
     "description": "Reviews and ratings, which a review farm posts in bulk to lift or sink an item.",
     "limits": [
      {
       "name": "review-items-per-session",
       "by": "session",
       "max": 10,
       "window": 86400,
       "distinct": "object",
       "verdict": "challenge",
       "description": "Different items one account reviews in a day."
      },
      {
       "name": "review-items-per-ip",
       "by": "ip",
       "max": 20,
       "window": 86400,
       "distinct": "object",
       "verdict": "challenge",
       "description": "Different items reviewed from one address in a day."
      }
     ]
    },
    "unread_session": {
     "description": "Posts to a session or token path with a body Oluso can't read, so a password in it can't be seen.",
     "limits": [
      {
       "name": "unread-session-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 900,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "Posts refused at session and token paths, from one address, with a body Oluso can't read: someone guessing passwords and hiding them."
      },
      {
       "name": "unread-session-ip-rate",
       "by": "ip",
       "max": 600,
       "window": 900,
       "verdict": "challenge",
       "description": "Posts to session and token paths from one address with a body Oluso can't read, refused or not. Raise max if many people behind one address save big sessions."
      },
      {
       "name": "unread-session-client-spread",
       "by": "fingerprint",
       "max": 10,
       "window": 900,
       "distinct": "ip",
       "min_distinct": 10,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.8,
       "description": "One client setup refused at session and token paths from many addresses, nearly every time, with bodies Oluso can't read: a password spray over proxies."
      },
      {
       "name": "unread-session-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.7,
       "description": "Posts with a body Oluso can't read, refused at session and token paths far more than usual, from any address."
      }
     ]
    }
   },
   "global_limits": [
    {
     "name": "not-found-spray",
     "by": "ip",
     "max": 20,
     "window": 600,
     "outcome": "not_found",
     "verdict": "challenge",
     "flag_ttl": 3600,
     "description": "One address asking for many pages that don't exist: a scanner."
    },
    {
     "name": "client-not-found-spread",
     "by": "fingerprint_ips",
     "max": 30,
     "window": 3600,
     "outcome": "not_found",
     "verdict": "challenge",
     "min_failure_ratio": 0.3,
     "description": "One client setup missing pages from many addresses, nearly every time: a scanner on rotating proxies."
    },
    {
     "name": "ip-rate",
     "by": "ip",
     "max": 120,
     "window": 60,
     "verdict": "challenge",
     "passable": true,
     "assets_as_one": 5,
     "description": "Requests per minute from one address, with five images, scripts, or other page assets counting as one. Passable, because a carrier or office address carries many people."
    },
    {
     "name": "many-tools",
     "by": "ip",
     "max": 4,
     "window": 3600,
     "distinct": "fingerprint",
     "outcome": "not_found",
     "verdict": "challenge",
     "flag_ttl": 86400,
     "description": "Several different clients missing pages from one address: one machine running several tools."
    },
    {
     "name": "server-error-spray",
     "by": "ip",
     "max": 10,
     "window": 600,
     "outcome": "error",
     "verdict": "challenge",
     "min_failure_ratio": 0.5,
     "description": "One address causing server errors over and over: someone probing for a weak spot."
    },
    {
     "name": "session-clone",
     "by": "session_clients",
     "max": 1,
     "window": 3600,
     "verdict": "challenge",
     "description": "A signed-in session used by two different programs, such as a cookie copied from a browser into a script."
    }
   ],
   "keys": {
    "phone": {
     "normalize": "digits",
     "description": "The number a code is sent to, in international format. Only its digits count, so +44 7700 900123 and 447700900123 are one number."
    },
    "phone_prefix": {
     "prefix_of": "phone",
     "digits": 4,
     "description": "The number's first four digits: its country code and, for a +1 number, its area code."
    },
    "card": {
     "description": "The card fingerprint your payment processor returns."
    },
    "code": {
     "description": "The coupon, voucher, or gift card code."
    }
   },
   "outcomes": {
    "code_verified": "success",
    "wrong_code": "failure",
    "card_declined": "failure",
    "purchased": "success",
    "invalid_code": "failure"
   }
  }
 ],
 [
  "saas",
  "Software and APIs: trial farming, API key abuse, bulk exports, and invite spam.",
  {
   "version": "saas-template-1",
   "description": "For software sold online: free trial farming, API key sharing and guessing, bulk exports, invite spam, webhooks aimed inside your network, and card testing on the billing page. Starts in shadow mode. Change each route's path to yours, set session_keys to the cookie your framework uses for sessions, and report the outcomes this policy names (the X-Oluso-Outcome header or your adapter's outcome attribute). Then replay your logs with python -m oluso.replay and enforce one route at a time.",
   "mode": "shadow",
   "session_keys": [
    "sessionid"
   ],
   "address_flag_verdict": "challenge",
   "routes": [
    {
     "name": "sign-in",
     "path_prefix": "/login",
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Where your sign-in form posts. Change the path to yours."
    },
    {
     "name": "password-reset",
     "path_prefix": "/password-reset",
     "action": "reset",
     "methods": [
      "POST"
     ],
     "description": "Where a reset request posts."
    },
    {
     "name": "sign-up",
     "path_prefix": "/signup",
     "action": "signup",
     "methods": [
      "POST"
     ],
     "description": "Where your sign-up form posts."
    },
    {
     "name": "verify-email",
     "path_prefix": "/verify-email",
     "action": "verify_email",
     "methods": [
      "GET"
     ],
     "description": "The link in your verification email. Report email_verified when it works."
    },
    {
     "name": "send-code",
     "path_prefix": "/codes/send",
     "action": "send_code",
     "methods": [
      "POST"
     ],
     "description": "Where your app asks for a sign-in or verification code."
    },
    {
     "name": "verify-code",
     "path_prefix": "/codes/verify",
     "action": "verify_code",
     "methods": [
      "POST"
     ],
     "description": "Where the code is entered."
    },
    {
     "name": "api",
     "path_prefix": "/api/",
     "action": "api",
     "kind": "machine",
     "description": "Your API, called by your customers' own programs. A machine route, so browser checks are skipped; what the requests carry is still checked."
    },
    {
     "name": "export",
     "path_prefix": "/export",
     "action": "export",
     "description": "Where a user downloads their data in bulk."
    },
    {
     "name": "invites",
     "path_prefix": "/invites",
     "action": "invite",
     "methods": [
      "POST"
     ],
     "description": "Where a user invites someone by email. The email field is the target (TARGET_FIELDS)."
    },
    {
     "name": "outbound-webhooks",
     "path_prefix": "/integrations/webhooks",
     "action": "outbound_url",
     "methods": [
      "POST"
     ],
     "description": "Where a user gives you a URL that your server will call, such as a webhook or an import."
    },
    {
     "name": "checkout",
     "path_prefix": "/billing/checkout",
     "action": "checkout",
     "methods": [
      "POST"
     ],
     "description": "Where a payment is submitted."
    },
    {
     "name": "decoy",
     "path_prefix": "/admin-backup/",
     "decoy": true,
     "description": "A path no real user visits. Link it from nowhere; anyone who asks for it is scanning."
    },
    {
     "name": "api-sign-in-guess",
     "path_prefix": "/api/",
     "path_ends": [
      "login",
      "log-in",
      "log_in",
      "logon",
      "signin",
      "sign-in",
      "sign_in",
      "login_check",
      "wp-login.php",
      "callback/credentials"
     ],
     "action": "login",
     "methods": [
      "POST"
     ],
     "kind": "machine",
     "description": "Sign-in forms Oluso knows by how their path ends, under /api/, ahead of the route that takes the rest of it, with or without an extension such as .php. Once sign-in has your path, delete this route, or keep only the endings your app uses."
    },
    {
     "name": "api-session-guess",
     "path_prefix": "/api/",
     "path_ends": [
      "/auth",
      "api/auth",
      "/session",
      "api/session",
      "/sessions",
      "api/sessions",
      "auth/sessions",
      "/token",
      "api/token",
      "auth/token",
      "oauth/token",
      "oauth2/token",
      "connect/token",
      "openid-connect/token",
      "administrator/index.php",
      "/authenticate",
      "api/authenticate",
      "auth/authenticate",
      "user/authenticate",
      "users/authenticate",
      "auth/local",
      "login/*",
      "log-in/*",
      "log_in/*",
      "logon/*",
      "signin/*",
      "sign-in/*",
      "sign_in/*"
     ],
     "fields": [
      "password",
      "passwd",
      "pwd",
      "pass"
     ],
     "action": "login",
     "methods": [
      "POST"
     ],
     "kind": "machine",
     "description": "Sign-ins at paths that end in a word with other uses too, under /api/, ahead of the route that takes the rest of it, or that go on after a word for signing in. Only a request that carries a password counts, so restoring a session or refreshing a token doesn't."
    },
    {
     "name": "api-unread-sign-in-guess",
     "path_prefix": "/api/",
     "path_ends": [
      "/authenticate",
      "api/authenticate",
      "auth/authenticate",
      "user/authenticate",
      "users/authenticate",
      "auth/local",
      "login/*",
      "log-in/*",
      "log_in/*",
      "logon/*",
      "signin/*",
      "sign-in/*",
      "sign_in/*"
     ],
     "unread": true,
     "action": "login",
     "methods": [
      "POST"
     ],
     "kind": "machine",
     "description": "Posts under /api/, ahead of the route that takes the rest of it to the paths of session-guess that mean signing in and little else, with a body Oluso can't read. It could hold a password, so it counts as a sign-in. Delete this route when you delete api-session-guess."
    },
    {
     "name": "sign-in-guess",
     "path_prefix": "/",
     "path_ends": [
      "login",
      "log-in",
      "log_in",
      "logon",
      "signin",
      "sign-in",
      "sign_in",
      "login_check",
      "wp-login.php",
      "callback/credentials"
     ],
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Sign-in forms Oluso knows by how their path ends, in any folder, with or without an extension such as .php. Once sign-in has your path, delete this route, or keep only the endings your app uses."
    },
    {
     "name": "session-guess",
     "path_prefix": "/",
     "path_ends": [
      "/auth",
      "api/auth",
      "/session",
      "api/session",
      "/sessions",
      "api/sessions",
      "auth/sessions",
      "/token",
      "api/token",
      "auth/token",
      "oauth/token",
      "oauth2/token",
      "connect/token",
      "openid-connect/token",
      "administrator/index.php",
      "/authenticate",
      "api/authenticate",
      "auth/authenticate",
      "user/authenticate",
      "users/authenticate",
      "auth/local",
      "login/*",
      "log-in/*",
      "log_in/*",
      "logon/*",
      "signin/*",
      "sign-in/*",
      "sign_in/*"
     ],
     "fields": [
      "password",
      "passwd",
      "pwd",
      "pass"
     ],
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Sign-ins at paths that end in a word with other uses too, in any folder, or that go on after a word for signing in. Only a request that carries a password counts, so restoring a session or refreshing a token doesn't."
    },
    {
     "name": "unread-sign-in-guess",
     "path_prefix": "/",
     "path_ends": [
      "/authenticate",
      "api/authenticate",
      "auth/authenticate",
      "user/authenticate",
      "users/authenticate",
      "auth/local",
      "login/*",
      "log-in/*",
      "log_in/*",
      "logon/*",
      "signin/*",
      "sign-in/*",
      "sign_in/*"
     ],
     "unread": true,
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Posts in any folder to the paths of session-guess that mean signing in and little else, with a body Oluso can't read. It could hold a password, so it counts as a sign-in. Delete this route when you delete session-guess."
    },
    {
     "name": "unread-guess",
     "path_prefix": "/",
     "path_ends": [
      "/auth",
      "api/auth",
      "/session",
      "api/session",
      "/sessions",
      "api/sessions",
      "auth/sessions",
      "/token",
      "api/token",
      "auth/token",
      "oauth/token",
      "oauth2/token",
      "connect/token",
      "openid-connect/token",
      "administrator/index.php"
     ],
     "unread": true,
     "action": "unread_session",
     "methods": [
      "POST"
     ],
     "description": "Posts to the other paths of session-guess with a body Oluso can't read, so it can't tell whether there's a password in it. Delete this route when you delete session-guess."
    }
   ],
   "actions": {
    "default": {
     "description": "Every route no other action covers.",
     "challenge_at": 60,
     "block_at": 100,
     "limits": [
      {
       "name": "not-found-surge",
       "by": "all",
       "max": 60,
       "window": 600,
       "outcome": "not_found",
       "verdict": "challenge",
       "min_failure_ratio": 0.5,
       "description": "The whole site answering not found far more than usual."
      }
     ]
    },
    "login": {
     "description": "Sign-in. Report failure in the response status (401) or with the outcome header when your form re-renders with 200.",
     "challenge_at": 50,
     "block_at": 90,
     "weights": {
      "unread_input": 90
     },
     "limits": [
      {
       "name": "login-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 900,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "Failed sign-ins from one address."
      },
      {
       "name": "login-ip-burst",
       "by": "ip",
       "max": 30,
       "window": 300,
       "verdict": "challenge",
       "flag_ttl": 3600,
       "passable": true,
       "description": "Sign-in attempts from one address, failed or not."
      },
      {
       "name": "login-ip-pace",
       "by": "ip",
       "max": 5,
       "window": 10,
       "verdict": "challenge",
       "passable": true,
       "people_only": true,
       "description": "Requests to sign in from one address within ten seconds: a script, or many people at once. Every POST under the sign-in path counts, so raise max if a sign-in takes several. Passable, and it sets no flag, because an office can trip it."
      },
      {
       "name": "login-session-pace",
       "by": "session",
       "max": 4,
       "window": 10,
       "verdict": "challenge",
       "flag_ttl": 600,
       "passable": true,
       "people_only": true,
       "description": "Requests to sign in from one session within ten seconds, faster than a person retypes a password. Every POST under the sign-in path counts, so raise max if a sign-in takes several."
      },
      {
       "name": "login-accounts-per-ip",
       "by": "ip",
       "max": 10,
       "window": 3600,
       "distinct": "target",
       "outcome": "failure",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "min_failure_ratio": 0.8,
       "description": "One address failing on many different accounts, nearly every account it tries: credential stuffing."
      },
      {
       "name": "login-client-spread",
       "by": "fingerprint_ips",
       "max": 10,
       "window": 3600,
       "outcome": "failure",
       "verdict": "block",
       "flag_ttl": 3600,
       "min_failure_ratio": 0.8,
       "description": "One client setup failing from many addresses, nearly every time: a password spray over proxies."
      },
      {
       "name": "login-account-spread",
       "by": "target_ips",
       "max": 5,
       "window": 3600,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "One account failing from many addresses."
      },
      {
       "name": "login-account-day",
       "by": "target",
       "max": 20,
       "window": 86400,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "One account failing all day."
      },
      {
       "name": "login-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.7,
       "description": "The whole sign-in form failing far more than usual."
      }
     ]
    },
    "reset": {
     "description": "Password reset requests, which send an email or a text.",
     "challenge_at": 50,
     "block_at": 90,
     "weights": {
      "unread_input": 90
     },
     "limits": [
      {
       "name": "reset-ip",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Reset requests from one address."
      },
      {
       "name": "reset-account",
       "by": "target",
       "max": 3,
       "window": 3600,
       "verdict": "challenge",
       "description": "Reset requests for one account."
      },
      {
       "name": "reset-surge",
       "by": "all",
       "max": 30,
       "window": 3600,
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 168,
       "description": "Reset requests far above the usual rate."
      }
     ]
    },
    "verify_email": {
     "description": "Opening a verification link.",
     "limits": []
    },
    "signup": {
     "description": "Account creation. Fields that would make the new account an admin are refused.",
     "challenge_at": 50,
     "block_at": 90,
     "weights": {
      "unread_input": 90
     },
     "forbidden_fields": [
      "is_admin",
      "is_staff",
      "is_superuser",
      "role",
      "permissions"
     ],
     "limits": [
      {
       "name": "signup-ip",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Sign-ups from one address."
      },
      {
       "name": "signup-surge",
       "by": "all",
       "max": 30,
       "window": 3600,
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 168,
       "description": "Sign-ups far above the usual rate."
      },
      {
       "name": "signup-unverified",
       "by": "ip",
       "max": 3,
       "window": 86400,
       "verdict": "challenge",
       "confirmed_by": "email_verified",
       "description": "Sign-ups from one address whose email was never verified: accounts made to farm free trials or credits. A link opened on another device confirms nothing, so keep max above 1."
      }
     ]
    },
    "send_code": {
     "description": "Sending a code by text. Name the phone number's body field in KEY_FIELDS (phone), and list the destinations you serve in key_values, as in {\"phone_prefix\": [\"44\", \"33\"]}, so texts to anywhere else are refused. 1 covers every country that shares the +1 code; list area codes such as 1212 to serve only some of them.",
     "limits": [
      {
       "name": "code-ip",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Codes requested from one address."
      },
      {
       "name": "code-number",
       "by": "phone",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Codes sent to one number: someone flooding one person's phone."
      },
      {
       "name": "code-numbers-per-ip",
       "by": "ip",
       "max": 3,
       "window": 3600,
       "distinct": "phone",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "description": "One address asking for codes to many numbers."
      },
      {
       "name": "code-unverified-ip",
       "by": "ip",
       "max": 3,
       "window": 3600,
       "verdict": "challenge",
       "flag_ttl": 3600,
       "confirmed_by": "code_verified",
       "description": "Codes from one address that are never entered."
      },
      {
       "name": "code-unverified-prefix",
       "by": "phone_prefix",
       "max": 10,
       "window": 3600,
       "verdict": "challenge",
       "passable": true,
       "confirmed_by": "code_verified",
       "min_unconfirmed_ratio": 0.8,
       "description": "Texts to one number range that are almost never entered: SMS pumping, where the range's owner is paid for each text you send. Passable, so pumping can't shut the range for the people in it."
      },
      {
       "name": "code-surge",
       "by": "all",
       "max": 100,
       "window": 3600,
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 168,
       "description": "Codes sent far above the usual rate."
      }
     ]
    },
    "verify_code": {
     "description": "Entering a code. Report code_verified when it's right and wrong_code when it isn't.",
     "limits": [
      {
       "name": "verify-number-failures",
       "by": "phone",
       "max": 5,
       "window": 3600,
       "outcome": "wrong_code",
       "verdict": "challenge",
       "description": "Wrong codes for one number."
      },
      {
       "name": "verify-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 3600,
       "outcome": "wrong_code",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "description": "Wrong codes from one address."
      }
     ]
    },
    "api": {
     "description": "API calls. Name the header that carries the key in KEY_HEADERS (api_key).",
     "limits": [
      {
       "name": "api-key-rate",
       "by": "api_key",
       "max": 600,
       "window": 60,
       "verdict": "challenge",
       "description": "Calls per minute with one key."
      },
      {
       "name": "api-key-networks",
       "by": "api_key",
       "max": 20,
       "window": 3600,
       "distinct": "ip",
       "verdict": "challenge",
       "description": "One key used from many networks: shared or leaked. Raise max for customers who call from many servers."
      },
      {
       "name": "api-bad-keys",
       "by": "ip",
       "max": 20,
       "window": 600,
       "outcome": "failure",
       "verdict": "block",
       "flag_ttl": 3600,
       "description": "Wrong or revoked keys from one address: someone guessing keys."
      }
     ]
    },
    "export": {
     "description": "Bulk downloads of data, which a stolen session uses to take everything at once.",
     "limits": [
      {
       "name": "export-session",
       "by": "session",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Exports from one session in an hour."
      },
      {
       "name": "export-ip",
       "by": "ip",
       "max": 10,
       "window": 3600,
       "verdict": "challenge",
       "description": "Exports from one address in an hour."
      }
     ]
    },
    "invite": {
     "description": "Invitations, which spammers use to send mail from your domain.",
     "limits": [
      {
       "name": "invite-session",
       "by": "session",
       "max": 20,
       "window": 3600,
       "distinct": "target",
       "verdict": "challenge",
       "description": "Different people one account invites in an hour."
      },
      {
       "name": "invite-ip",
       "by": "ip",
       "max": 50,
       "window": 3600,
       "distinct": "target",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "description": "Different people invited from one address in an hour."
      }
     ]
    },
    "outbound_url": {
     "description": "URLs your server fetches. A URL aimed inside your network blocks the request, and an account needs trust tier 3.",
     "min_trust": 3,
     "below_trust": "hold",
     "fetches_urls": true,
     "limits": []
    },
    "checkout": {
     "description": "Payments. Report card_declined when the processor declines a card and success when it goes through, with the card's fingerprint from your processor as the card key.",
     "limits": [
      {
       "name": "checkout-session-declines",
       "by": "session",
       "max": 3,
       "window": 3600,
       "outcome": "card_declined",
       "verdict": "challenge",
       "description": "Declined cards in one session."
      },
      {
       "name": "checkout-ip-declines",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "outcome": "card_declined",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "description": "Declined cards from one address."
      },
      {
       "name": "checkout-cards-per-session",
       "by": "session",
       "max": 3,
       "window": 3600,
       "distinct": "card",
       "outcome": "card_declined",
       "verdict": "block",
       "flag_ttl": 3600,
       "description": "Different cards declined in one session: card testing."
      },
      {
       "name": "checkout-cards-per-ip",
       "by": "ip",
       "max": 4,
       "window": 3600,
       "distinct": "card",
       "outcome": "card_declined",
       "verdict": "block",
       "flag_ttl": 3600,
       "description": "Different cards declined from one address."
      },
      {
       "name": "checkout-card-declines",
       "by": "card",
       "max": 3,
       "window": 86400,
       "outcome": "card_declined",
       "verdict": "block",
       "flag_ttl": 86400,
       "description": "One card declined again and again: someone guessing its expiry date or security code."
      },
      {
       "name": "checkout-decline-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "card_declined",
       "verdict": "challenge",
       "min_failure_ratio": 0.5,
       "description": "Payments declined far more than usual across the whole checkout."
      }
     ]
    },
    "unread_session": {
     "description": "Posts to a session or token path with a body Oluso can't read, so a password in it can't be seen.",
     "limits": [
      {
       "name": "unread-session-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 900,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "Posts refused at session and token paths, from one address, with a body Oluso can't read: someone guessing passwords and hiding them."
      },
      {
       "name": "unread-session-ip-rate",
       "by": "ip",
       "max": 600,
       "window": 900,
       "verdict": "challenge",
       "description": "Posts to session and token paths from one address with a body Oluso can't read, refused or not. Raise max if many people behind one address save big sessions."
      },
      {
       "name": "unread-session-client-spread",
       "by": "fingerprint",
       "max": 10,
       "window": 900,
       "distinct": "ip",
       "min_distinct": 10,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.8,
       "description": "One client setup refused at session and token paths from many addresses, nearly every time, with bodies Oluso can't read: a password spray over proxies."
      },
      {
       "name": "unread-session-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.7,
       "description": "Posts with a body Oluso can't read, refused at session and token paths far more than usual, from any address."
      }
     ]
    }
   },
   "global_limits": [
    {
     "name": "not-found-spray",
     "by": "ip",
     "max": 20,
     "window": 600,
     "outcome": "not_found",
     "verdict": "challenge",
     "flag_ttl": 3600,
     "description": "One address asking for many pages that don't exist: a scanner."
    },
    {
     "name": "client-not-found-spread",
     "by": "fingerprint_ips",
     "max": 30,
     "window": 3600,
     "outcome": "not_found",
     "verdict": "challenge",
     "min_failure_ratio": 0.3,
     "description": "One client setup missing pages from many addresses, nearly every time: a scanner on rotating proxies."
    },
    {
     "name": "ip-rate",
     "by": "ip",
     "max": 120,
     "window": 60,
     "verdict": "challenge",
     "passable": true,
     "assets_as_one": 5,
     "description": "Requests per minute from one address, with five images, scripts, or other page assets counting as one. Passable, because a carrier or office address carries many people."
    },
    {
     "name": "many-tools",
     "by": "ip",
     "max": 4,
     "window": 3600,
     "distinct": "fingerprint",
     "outcome": "not_found",
     "verdict": "challenge",
     "flag_ttl": 86400,
     "description": "Several different clients missing pages from one address: one machine running several tools."
    },
    {
     "name": "server-error-spray",
     "by": "ip",
     "max": 10,
     "window": 600,
     "outcome": "error",
     "verdict": "challenge",
     "min_failure_ratio": 0.5,
     "description": "One address causing server errors over and over: someone probing for a weak spot."
    },
    {
     "name": "session-clone",
     "by": "session_clients",
     "max": 1,
     "window": 3600,
     "verdict": "challenge",
     "description": "A signed-in session used by two different programs, such as a cookie copied from a browser into a script."
    }
   ],
   "keys": {
    "phone": {
     "normalize": "digits",
     "description": "The number a code is sent to, in international format. Only its digits count, so +44 7700 900123 and 447700900123 are one number."
    },
    "phone_prefix": {
     "prefix_of": "phone",
     "digits": 4,
     "description": "The number's first four digits: its country code and, for a +1 number, its area code."
    },
    "api_key": {
     "description": "The API key a call carries. Only a salted hash is kept."
    },
    "card": {
     "description": "The card fingerprint your payment processor returns."
    }
   },
   "outcomes": {
    "email_verified": "success",
    "code_verified": "success",
    "wrong_code": "failure",
    "card_declined": "failure"
   }
  }
 ],
 [
  "marketplace",
  "Marketplaces: fake listings, message spam, review farms, and seller payouts.",
  {
   "version": "marketplace-template-1",
   "description": "For a marketplace: fake listings, message spam, review farms, listing scrapers, card testing, and seller payouts. Starts in shadow mode. Change each route's path to yours, set session_keys to the cookie your framework uses for sessions, and report the outcomes this policy names (the X-Oluso-Outcome header or your adapter's outcome attribute). Then replay your logs with python -m oluso.replay and enforce one route at a time.",
   "mode": "shadow",
   "session_keys": [
    "sessionid"
   ],
   "address_flag_verdict": "challenge",
   "routes": [
    {
     "name": "sign-in",
     "path_prefix": "/login",
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Where your sign-in form posts. Change the path to yours."
    },
    {
     "name": "password-reset",
     "path_prefix": "/password-reset",
     "action": "reset",
     "methods": [
      "POST"
     ],
     "description": "Where a reset request posts."
    },
    {
     "name": "sign-up",
     "path_prefix": "/signup",
     "action": "signup",
     "methods": [
      "POST"
     ],
     "description": "Where your sign-up form posts."
    },
    {
     "name": "send-code",
     "path_prefix": "/codes/send",
     "action": "send_code",
     "methods": [
      "POST"
     ],
     "description": "Where your app asks for a sign-in or verification code."
    },
    {
     "name": "verify-code",
     "path_prefix": "/codes/verify",
     "action": "verify_code",
     "methods": [
      "POST"
     ],
     "description": "Where the code is entered."
    },
    {
     "name": "browse",
     "path_prefix": "/listings/",
     "action": "browse",
     "methods": [
      "GET"
     ],
     "description": "Your listing pages."
    },
    {
     "name": "search",
     "path_prefix": "/search",
     "action": "search",
     "methods": [
      "GET"
     ],
     "description": "Your search."
    },
    {
     "name": "listing",
     "path_prefix": "/listings/new",
     "action": "listing",
     "methods": [
      "POST"
     ],
     "description": "Where a listing is posted."
    },
    {
     "name": "messages",
     "path_prefix": "/messages",
     "action": "message",
     "methods": [
      "POST"
     ],
     "description": "Where one user messages another."
    },
    {
     "name": "reviews",
     "path_prefix": "/reviews",
     "action": "review",
     "methods": [
      "POST"
     ],
     "description": "Where a review or rating is posted. Put the item's id in the path or an id field."
    },
    {
     "name": "checkout",
     "path_prefix": "/checkout",
     "action": "checkout",
     "methods": [
      "POST"
     ],
     "description": "Where a payment is submitted."
    },
    {
     "name": "payouts",
     "path_prefix": "/payouts",
     "action": "payout",
     "methods": [
      "POST"
     ],
     "description": "Where a seller or user withdraws their balance."
    },
    {
     "name": "payout-account",
     "path_prefix": "/payout-accounts",
     "action": "payout_account",
     "methods": [
      "POST"
     ],
     "description": "Where a bank account or card for payouts is added."
    },
    {
     "name": "decoy",
     "path_prefix": "/admin-backup/",
     "decoy": true,
     "description": "A path no real user visits. Link it from nowhere; anyone who asks for it is scanning."
    },
    {
     "name": "sign-in-guess",
     "path_prefix": "/",
     "path_ends": [
      "login",
      "log-in",
      "log_in",
      "logon",
      "signin",
      "sign-in",
      "sign_in",
      "login_check",
      "wp-login.php",
      "callback/credentials"
     ],
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Sign-in forms Oluso knows by how their path ends, in any folder, with or without an extension such as .php. Once sign-in has your path, delete this route, or keep only the endings your app uses."
    },
    {
     "name": "session-guess",
     "path_prefix": "/",
     "path_ends": [
      "/auth",
      "api/auth",
      "/session",
      "api/session",
      "/sessions",
      "api/sessions",
      "auth/sessions",
      "/token",
      "api/token",
      "auth/token",
      "oauth/token",
      "oauth2/token",
      "connect/token",
      "openid-connect/token",
      "administrator/index.php",
      "/authenticate",
      "api/authenticate",
      "auth/authenticate",
      "user/authenticate",
      "users/authenticate",
      "auth/local",
      "login/*",
      "log-in/*",
      "log_in/*",
      "logon/*",
      "signin/*",
      "sign-in/*",
      "sign_in/*"
     ],
     "fields": [
      "password",
      "passwd",
      "pwd",
      "pass"
     ],
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Sign-ins at paths that end in a word with other uses too, in any folder, or that go on after a word for signing in. Only a request that carries a password counts, so restoring a session or refreshing a token doesn't."
    },
    {
     "name": "unread-sign-in-guess",
     "path_prefix": "/",
     "path_ends": [
      "/authenticate",
      "api/authenticate",
      "auth/authenticate",
      "user/authenticate",
      "users/authenticate",
      "auth/local",
      "login/*",
      "log-in/*",
      "log_in/*",
      "logon/*",
      "signin/*",
      "sign-in/*",
      "sign_in/*"
     ],
     "unread": true,
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Posts in any folder to the paths of session-guess that mean signing in and little else, with a body Oluso can't read. It could hold a password, so it counts as a sign-in. Delete this route when you delete session-guess."
    },
    {
     "name": "unread-guess",
     "path_prefix": "/",
     "path_ends": [
      "/auth",
      "api/auth",
      "/session",
      "api/session",
      "/sessions",
      "api/sessions",
      "auth/sessions",
      "/token",
      "api/token",
      "auth/token",
      "oauth/token",
      "oauth2/token",
      "connect/token",
      "openid-connect/token",
      "administrator/index.php"
     ],
     "unread": true,
     "action": "unread_session",
     "methods": [
      "POST"
     ],
     "description": "Posts to the other paths of session-guess with a body Oluso can't read, so it can't tell whether there's a password in it. Delete this route when you delete session-guess."
    }
   ],
   "actions": {
    "default": {
     "description": "Every route no other action covers.",
     "challenge_at": 60,
     "block_at": 100,
     "limits": [
      {
       "name": "not-found-surge",
       "by": "all",
       "max": 60,
       "window": 600,
       "outcome": "not_found",
       "verdict": "challenge",
       "min_failure_ratio": 0.5,
       "description": "The whole site answering not found far more than usual."
      }
     ]
    },
    "login": {
     "description": "Sign-in. Report failure in the response status (401) or with the outcome header when your form re-renders with 200.",
     "challenge_at": 50,
     "block_at": 90,
     "weights": {
      "unread_input": 90
     },
     "limits": [
      {
       "name": "login-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 900,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "Failed sign-ins from one address."
      },
      {
       "name": "login-ip-burst",
       "by": "ip",
       "max": 30,
       "window": 300,
       "verdict": "challenge",
       "flag_ttl": 3600,
       "passable": true,
       "description": "Sign-in attempts from one address, failed or not."
      },
      {
       "name": "login-ip-pace",
       "by": "ip",
       "max": 5,
       "window": 10,
       "verdict": "challenge",
       "passable": true,
       "people_only": true,
       "description": "Requests to sign in from one address within ten seconds: a script, or many people at once. Every POST under the sign-in path counts, so raise max if a sign-in takes several. Passable, and it sets no flag, because an office can trip it."
      },
      {
       "name": "login-session-pace",
       "by": "session",
       "max": 4,
       "window": 10,
       "verdict": "challenge",
       "flag_ttl": 600,
       "passable": true,
       "people_only": true,
       "description": "Requests to sign in from one session within ten seconds, faster than a person retypes a password. Every POST under the sign-in path counts, so raise max if a sign-in takes several."
      },
      {
       "name": "login-accounts-per-ip",
       "by": "ip",
       "max": 10,
       "window": 3600,
       "distinct": "target",
       "outcome": "failure",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "min_failure_ratio": 0.8,
       "description": "One address failing on many different accounts, nearly every account it tries: credential stuffing."
      },
      {
       "name": "login-client-spread",
       "by": "fingerprint_ips",
       "max": 10,
       "window": 3600,
       "outcome": "failure",
       "verdict": "block",
       "flag_ttl": 3600,
       "min_failure_ratio": 0.8,
       "description": "One client setup failing from many addresses, nearly every time: a password spray over proxies."
      },
      {
       "name": "login-account-spread",
       "by": "target_ips",
       "max": 5,
       "window": 3600,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "One account failing from many addresses."
      },
      {
       "name": "login-account-day",
       "by": "target",
       "max": 20,
       "window": 86400,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "One account failing all day."
      },
      {
       "name": "login-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.7,
       "description": "The whole sign-in form failing far more than usual."
      }
     ]
    },
    "reset": {
     "description": "Password reset requests, which send an email or a text.",
     "challenge_at": 50,
     "block_at": 90,
     "weights": {
      "unread_input": 90
     },
     "limits": [
      {
       "name": "reset-ip",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Reset requests from one address."
      },
      {
       "name": "reset-account",
       "by": "target",
       "max": 3,
       "window": 3600,
       "verdict": "challenge",
       "description": "Reset requests for one account."
      },
      {
       "name": "reset-surge",
       "by": "all",
       "max": 30,
       "window": 3600,
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 168,
       "description": "Reset requests far above the usual rate."
      }
     ]
    },
    "signup": {
     "description": "Account creation. Fields that would make the new account an admin are refused.",
     "challenge_at": 50,
     "block_at": 90,
     "weights": {
      "unread_input": 90
     },
     "forbidden_fields": [
      "is_admin",
      "is_staff",
      "is_superuser",
      "role",
      "permissions"
     ],
     "limits": [
      {
       "name": "signup-ip",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Sign-ups from one address."
      },
      {
       "name": "signup-surge",
       "by": "all",
       "max": 30,
       "window": 3600,
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 168,
       "description": "Sign-ups far above the usual rate."
      }
     ]
    },
    "send_code": {
     "description": "Sending a code by text. Name the phone number's body field in KEY_FIELDS (phone), and list the destinations you serve in key_values, as in {\"phone_prefix\": [\"44\", \"33\"]}, so texts to anywhere else are refused. 1 covers every country that shares the +1 code; list area codes such as 1212 to serve only some of them.",
     "limits": [
      {
       "name": "code-ip",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Codes requested from one address."
      },
      {
       "name": "code-number",
       "by": "phone",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Codes sent to one number: someone flooding one person's phone."
      },
      {
       "name": "code-numbers-per-ip",
       "by": "ip",
       "max": 3,
       "window": 3600,
       "distinct": "phone",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "description": "One address asking for codes to many numbers."
      },
      {
       "name": "code-unverified-ip",
       "by": "ip",
       "max": 3,
       "window": 3600,
       "verdict": "challenge",
       "flag_ttl": 3600,
       "confirmed_by": "code_verified",
       "description": "Codes from one address that are never entered."
      },
      {
       "name": "code-unverified-prefix",
       "by": "phone_prefix",
       "max": 10,
       "window": 3600,
       "verdict": "challenge",
       "passable": true,
       "confirmed_by": "code_verified",
       "min_unconfirmed_ratio": 0.8,
       "description": "Texts to one number range that are almost never entered: SMS pumping, where the range's owner is paid for each text you send. Passable, so pumping can't shut the range for the people in it."
      },
      {
       "name": "code-surge",
       "by": "all",
       "max": 100,
       "window": 3600,
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 168,
       "description": "Codes sent far above the usual rate."
      }
     ]
    },
    "verify_code": {
     "description": "Entering a code. Report code_verified when it's right and wrong_code when it isn't.",
     "limits": [
      {
       "name": "verify-number-failures",
       "by": "phone",
       "max": 5,
       "window": 3600,
       "outcome": "wrong_code",
       "verdict": "challenge",
       "description": "Wrong codes for one number."
      },
      {
       "name": "verify-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 3600,
       "outcome": "wrong_code",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "description": "Wrong codes from one address."
      }
     ]
    },
    "browse": {
     "description": "Reading listing. Pages count by path, so names in the address (/blue-shirt) count as well as numbers.",
     "limits": [
      {
       "name": "browse-pages-per-ip",
       "by": "ip",
       "max": 300,
       "window": 600,
       "distinct": "path",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "passable": true,
       "description": "Different listing pages read from one address in ten minutes. Passable, since many people can share an address."
      },
      {
       "name": "browse-pages-per-session",
       "by": "session",
       "max": 500,
       "window": 3600,
       "distinct": "path",
       "verdict": "challenge",
       "description": "Different listing pages read in one session in an hour: a signed-in scraper that changes address."
      }
     ]
    },
    "search": {
     "description": "Search, which costs more to serve than a page.",
     "limits": [
      {
       "name": "search-ip",
       "by": "ip",
       "max": 60,
       "window": 60,
       "verdict": "challenge",
       "passable": true,
       "description": "Searches per minute from one address."
      },
      {
       "name": "search-session",
       "by": "session",
       "max": 120,
       "window": 600,
       "verdict": "challenge",
       "description": "Searches from one session in ten minutes."
      }
     ]
    },
    "listing": {
     "description": "Posting a listing.",
     "limits": [
      {
       "name": "listing-session",
       "by": "session",
       "max": 5,
       "window": 600,
       "verdict": "challenge",
       "description": "Listings from one session in ten minutes."
      },
      {
       "name": "listing-ip",
       "by": "ip",
       "max": 10,
       "window": 600,
       "verdict": "challenge",
       "passable": true,
       "description": "Listings from one address in ten minutes."
      }
     ]
    },
    "message": {
     "description": "Messages between users. Name the recipient's body field in KEY_FIELDS (recipient).",
     "limits": [
      {
       "name": "message-session",
       "by": "session",
       "max": 20,
       "window": 600,
       "verdict": "challenge",
       "description": "Messages from one session in ten minutes."
      },
      {
       "name": "message-recipients-per-session",
       "by": "session",
       "max": 20,
       "window": 3600,
       "distinct": "recipient",
       "verdict": "challenge",
       "description": "One account messaging many different people."
      },
      {
       "name": "message-recipients-per-ip",
       "by": "ip",
       "max": 40,
       "window": 3600,
       "distinct": "recipient",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "description": "One address messaging many different people."
      }
     ]
    },
    "review": {
     "description": "Reviews and ratings, which a review farm posts in bulk to lift or sink an item.",
     "limits": [
      {
       "name": "review-items-per-session",
       "by": "session",
       "max": 10,
       "window": 86400,
       "distinct": "object",
       "verdict": "challenge",
       "description": "Different items one account reviews in a day."
      },
      {
       "name": "review-items-per-ip",
       "by": "ip",
       "max": 20,
       "window": 86400,
       "distinct": "object",
       "verdict": "challenge",
       "description": "Different items reviewed from one address in a day."
      }
     ]
    },
    "checkout": {
     "description": "Payments. Report card_declined when the processor declines a card and success when it goes through, with the card's fingerprint from your processor as the card key.",
     "limits": [
      {
       "name": "checkout-session-declines",
       "by": "session",
       "max": 3,
       "window": 3600,
       "outcome": "card_declined",
       "verdict": "challenge",
       "description": "Declined cards in one session."
      },
      {
       "name": "checkout-ip-declines",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "outcome": "card_declined",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "description": "Declined cards from one address."
      },
      {
       "name": "checkout-cards-per-session",
       "by": "session",
       "max": 3,
       "window": 3600,
       "distinct": "card",
       "outcome": "card_declined",
       "verdict": "block",
       "flag_ttl": 3600,
       "description": "Different cards declined in one session: card testing."
      },
      {
       "name": "checkout-cards-per-ip",
       "by": "ip",
       "max": 4,
       "window": 3600,
       "distinct": "card",
       "outcome": "card_declined",
       "verdict": "block",
       "flag_ttl": 3600,
       "description": "Different cards declined from one address."
      },
      {
       "name": "checkout-card-declines",
       "by": "card",
       "max": 3,
       "window": 86400,
       "outcome": "card_declined",
       "verdict": "block",
       "flag_ttl": 86400,
       "description": "One card declined again and again: someone guessing its expiry date or security code."
      },
      {
       "name": "checkout-decline-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "card_declined",
       "verdict": "challenge",
       "min_failure_ratio": 0.5,
       "description": "Payments declined far more than usual across the whole checkout."
      }
     ]
    },
    "payout": {
     "description": "Withdrawals. An account needs trust tier 2 (see TRUST_PROVIDER) to withdraw; below it the request is held.",
     "min_trust": 2,
     "below_trust": "hold",
     "limits": [
      {
       "name": "payout-race-session",
       "by": "session",
       "max": 3,
       "window": 2,
       "verdict": "block",
       "flag_ttl": 600,
       "description": "Withdrawals from one session within two seconds."
      },
      {
       "name": "payout-session-day",
       "by": "session",
       "max": 5,
       "window": 86400,
       "verdict": "hold",
       "description": "Withdrawals from one session in a day."
      }
     ]
    },
    "payout_account": {
     "description": "Adding a place to send money. An account needs trust tier 3 to add one.",
     "min_trust": 3,
     "below_trust": "hold",
     "limits": [
      {
       "name": "payout-account-session",
       "by": "session",
       "max": 3,
       "window": 86400,
       "verdict": "hold",
       "description": "Payout accounts added in one session in a day."
      }
     ]
    },
    "unread_session": {
     "description": "Posts to a session or token path with a body Oluso can't read, so a password in it can't be seen.",
     "limits": [
      {
       "name": "unread-session-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 900,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "Posts refused at session and token paths, from one address, with a body Oluso can't read: someone guessing passwords and hiding them."
      },
      {
       "name": "unread-session-ip-rate",
       "by": "ip",
       "max": 600,
       "window": 900,
       "verdict": "challenge",
       "description": "Posts to session and token paths from one address with a body Oluso can't read, refused or not. Raise max if many people behind one address save big sessions."
      },
      {
       "name": "unread-session-client-spread",
       "by": "fingerprint",
       "max": 10,
       "window": 900,
       "distinct": "ip",
       "min_distinct": 10,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.8,
       "description": "One client setup refused at session and token paths from many addresses, nearly every time, with bodies Oluso can't read: a password spray over proxies."
      },
      {
       "name": "unread-session-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.7,
       "description": "Posts with a body Oluso can't read, refused at session and token paths far more than usual, from any address."
      }
     ]
    }
   },
   "global_limits": [
    {
     "name": "not-found-spray",
     "by": "ip",
     "max": 20,
     "window": 600,
     "outcome": "not_found",
     "verdict": "challenge",
     "flag_ttl": 3600,
     "description": "One address asking for many pages that don't exist: a scanner."
    },
    {
     "name": "client-not-found-spread",
     "by": "fingerprint_ips",
     "max": 30,
     "window": 3600,
     "outcome": "not_found",
     "verdict": "challenge",
     "min_failure_ratio": 0.3,
     "description": "One client setup missing pages from many addresses, nearly every time: a scanner on rotating proxies."
    },
    {
     "name": "ip-rate",
     "by": "ip",
     "max": 120,
     "window": 60,
     "verdict": "challenge",
     "passable": true,
     "assets_as_one": 5,
     "description": "Requests per minute from one address, with five images, scripts, or other page assets counting as one. Passable, because a carrier or office address carries many people."
    },
    {
     "name": "many-tools",
     "by": "ip",
     "max": 4,
     "window": 3600,
     "distinct": "fingerprint",
     "outcome": "not_found",
     "verdict": "challenge",
     "flag_ttl": 86400,
     "description": "Several different clients missing pages from one address: one machine running several tools."
    },
    {
     "name": "server-error-spray",
     "by": "ip",
     "max": 10,
     "window": 600,
     "outcome": "error",
     "verdict": "challenge",
     "min_failure_ratio": 0.5,
     "description": "One address causing server errors over and over: someone probing for a weak spot."
    },
    {
     "name": "session-clone",
     "by": "session_clients",
     "max": 1,
     "window": 3600,
     "verdict": "challenge",
     "description": "A signed-in session used by two different programs, such as a cookie copied from a browser into a script."
    }
   ],
   "keys": {
    "phone": {
     "normalize": "digits",
     "description": "The number a code is sent to, in international format. Only its digits count, so +44 7700 900123 and 447700900123 are one number."
    },
    "phone_prefix": {
     "prefix_of": "phone",
     "digits": 4,
     "description": "The number's first four digits: its country code and, for a +1 number, its area code."
    },
    "recipient": {
     "description": "The user a message is sent to."
    },
    "card": {
     "description": "The card fingerprint your payment processor returns."
    }
   },
   "outcomes": {
    "code_verified": "success",
    "wrong_code": "failure",
    "card_declined": "failure"
   }
  }
 ],
 [
  "wallet",
  "Wallets, gift cards, and payouts: account takeover, races, and payout changes.",
  {
   "version": "wallet-template-1",
   "description": "For a business that holds balances: account takeover, double-spend races, payout account changes, record scraping, and callbacks from payment and messaging providers. Pair it with oluso.money, which watches the money itself. Starts in shadow mode. Change each route's path to yours, set session_keys to the cookie your framework uses for sessions, and report the outcomes this policy names (the X-Oluso-Outcome header or your adapter's outcome attribute). Then replay your logs with python -m oluso.replay and enforce one route at a time.",
   "mode": "shadow",
   "session_keys": [
    "sessionid"
   ],
   "address_flag_verdict": "challenge",
   "routes": [
    {
     "name": "sign-in",
     "path_prefix": "/login",
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Where your sign-in form posts. Change the path to yours."
    },
    {
     "name": "password-reset",
     "path_prefix": "/password-reset",
     "action": "reset",
     "methods": [
      "POST"
     ],
     "description": "Where a reset request posts."
    },
    {
     "name": "sign-up",
     "path_prefix": "/signup",
     "action": "signup",
     "methods": [
      "POST"
     ],
     "description": "Where your sign-up form posts."
    },
    {
     "name": "send-code",
     "path_prefix": "/codes/send",
     "action": "send_code",
     "methods": [
      "POST"
     ],
     "description": "Where your app asks for a sign-in or verification code."
    },
    {
     "name": "verify-code",
     "path_prefix": "/codes/verify",
     "action": "verify_code",
     "methods": [
      "POST"
     ],
     "description": "Where the code is entered."
    },
    {
     "name": "transfers",
     "path_prefix": "/transfers",
     "action": "transfer",
     "methods": [
      "POST"
     ],
     "description": "Where money moves between accounts or out of one."
    },
    {
     "name": "payout-account",
     "path_prefix": "/payout-accounts",
     "action": "payout_account",
     "methods": [
      "POST"
     ],
     "description": "Where a bank account or card for payouts is added."
    },
    {
     "name": "records",
     "path_prefix": "/statements/",
     "action": "records",
     "methods": [
      "GET"
     ],
     "description": "Pages that show one record each, such as a statement or an order."
    },
    {
     "name": "payment-webhook",
     "path_prefix": "/webhooks/payments/",
     "action": "payment_webhook",
     "kind": "machine",
     "allow_networks": [
      "192.0.2.20/32"
     ],
     "description": "Your payment processor's callbacks. List the networks it publishes in allow_networks."
    },
    {
     "name": "sms-callback",
     "path_prefix": "/callbacks/sms/REPLACE-WITH-A-SECRET-PATH/",
     "action": "gateway",
     "kind": "machine",
     "allow_networks": [
      "192.0.2.10/32"
     ],
     "description": "Your SMS or voice gateway's callbacks. Give the path a secret part and list the gateway's networks."
    },
    {
     "name": "decoy",
     "path_prefix": "/admin-backup/",
     "decoy": true,
     "description": "A path no real user visits. Link it from nowhere; anyone who asks for it is scanning."
    },
    {
     "name": "sign-in-guess",
     "path_prefix": "/",
     "path_ends": [
      "login",
      "log-in",
      "log_in",
      "logon",
      "signin",
      "sign-in",
      "sign_in",
      "login_check",
      "wp-login.php",
      "callback/credentials"
     ],
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Sign-in forms Oluso knows by how their path ends, in any folder, with or without an extension such as .php. Once sign-in has your path, delete this route, or keep only the endings your app uses."
    },
    {
     "name": "session-guess",
     "path_prefix": "/",
     "path_ends": [
      "/auth",
      "api/auth",
      "/session",
      "api/session",
      "/sessions",
      "api/sessions",
      "auth/sessions",
      "/token",
      "api/token",
      "auth/token",
      "oauth/token",
      "oauth2/token",
      "connect/token",
      "openid-connect/token",
      "administrator/index.php",
      "/authenticate",
      "api/authenticate",
      "auth/authenticate",
      "user/authenticate",
      "users/authenticate",
      "auth/local",
      "login/*",
      "log-in/*",
      "log_in/*",
      "logon/*",
      "signin/*",
      "sign-in/*",
      "sign_in/*"
     ],
     "fields": [
      "password",
      "passwd",
      "pwd",
      "pass"
     ],
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Sign-ins at paths that end in a word with other uses too, in any folder, or that go on after a word for signing in. Only a request that carries a password counts, so restoring a session or refreshing a token doesn't."
    },
    {
     "name": "unread-sign-in-guess",
     "path_prefix": "/",
     "path_ends": [
      "/authenticate",
      "api/authenticate",
      "auth/authenticate",
      "user/authenticate",
      "users/authenticate",
      "auth/local",
      "login/*",
      "log-in/*",
      "log_in/*",
      "logon/*",
      "signin/*",
      "sign-in/*",
      "sign_in/*"
     ],
     "unread": true,
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Posts in any folder to the paths of session-guess that mean signing in and little else, with a body Oluso can't read. It could hold a password, so it counts as a sign-in. Delete this route when you delete session-guess."
    },
    {
     "name": "unread-guess",
     "path_prefix": "/",
     "path_ends": [
      "/auth",
      "api/auth",
      "/session",
      "api/session",
      "/sessions",
      "api/sessions",
      "auth/sessions",
      "/token",
      "api/token",
      "auth/token",
      "oauth/token",
      "oauth2/token",
      "connect/token",
      "openid-connect/token",
      "administrator/index.php"
     ],
     "unread": true,
     "action": "unread_session",
     "methods": [
      "POST"
     ],
     "description": "Posts to the other paths of session-guess with a body Oluso can't read, so it can't tell whether there's a password in it. Delete this route when you delete session-guess."
    }
   ],
   "actions": {
    "default": {
     "description": "Every route no other action covers.",
     "challenge_at": 60,
     "block_at": 100,
     "limits": [
      {
       "name": "not-found-surge",
       "by": "all",
       "max": 60,
       "window": 600,
       "outcome": "not_found",
       "verdict": "challenge",
       "min_failure_ratio": 0.5,
       "description": "The whole site answering not found far more than usual."
      }
     ]
    },
    "login": {
     "description": "Sign-in. Report failure in the response status (401) or with the outcome header when your form re-renders with 200.",
     "challenge_at": 50,
     "block_at": 90,
     "weights": {
      "unread_input": 90
     },
     "limits": [
      {
       "name": "login-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 900,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "Failed sign-ins from one address."
      },
      {
       "name": "login-ip-burst",
       "by": "ip",
       "max": 30,
       "window": 300,
       "verdict": "challenge",
       "flag_ttl": 3600,
       "passable": true,
       "description": "Sign-in attempts from one address, failed or not."
      },
      {
       "name": "login-ip-pace",
       "by": "ip",
       "max": 5,
       "window": 10,
       "verdict": "challenge",
       "passable": true,
       "people_only": true,
       "description": "Requests to sign in from one address within ten seconds: a script, or many people at once. Every POST under the sign-in path counts, so raise max if a sign-in takes several. Passable, and it sets no flag, because an office can trip it."
      },
      {
       "name": "login-session-pace",
       "by": "session",
       "max": 4,
       "window": 10,
       "verdict": "challenge",
       "flag_ttl": 600,
       "passable": true,
       "people_only": true,
       "description": "Requests to sign in from one session within ten seconds, faster than a person retypes a password. Every POST under the sign-in path counts, so raise max if a sign-in takes several."
      },
      {
       "name": "login-accounts-per-ip",
       "by": "ip",
       "max": 10,
       "window": 3600,
       "distinct": "target",
       "outcome": "failure",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "min_failure_ratio": 0.8,
       "description": "One address failing on many different accounts, nearly every account it tries: credential stuffing."
      },
      {
       "name": "login-client-spread",
       "by": "fingerprint_ips",
       "max": 10,
       "window": 3600,
       "outcome": "failure",
       "verdict": "block",
       "flag_ttl": 3600,
       "min_failure_ratio": 0.8,
       "description": "One client setup failing from many addresses, nearly every time: a password spray over proxies."
      },
      {
       "name": "login-account-spread",
       "by": "target_ips",
       "max": 5,
       "window": 3600,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "One account failing from many addresses."
      },
      {
       "name": "login-account-day",
       "by": "target",
       "max": 20,
       "window": 86400,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "One account failing all day."
      },
      {
       "name": "login-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.7,
       "description": "The whole sign-in form failing far more than usual."
      }
     ]
    },
    "reset": {
     "description": "Password reset requests, which send an email or a text.",
     "challenge_at": 50,
     "block_at": 90,
     "weights": {
      "unread_input": 90
     },
     "limits": [
      {
       "name": "reset-ip",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Reset requests from one address."
      },
      {
       "name": "reset-account",
       "by": "target",
       "max": 3,
       "window": 3600,
       "verdict": "challenge",
       "description": "Reset requests for one account."
      },
      {
       "name": "reset-surge",
       "by": "all",
       "max": 30,
       "window": 3600,
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 168,
       "description": "Reset requests far above the usual rate."
      }
     ]
    },
    "signup": {
     "description": "Account creation. Fields that would make the new account an admin are refused.",
     "challenge_at": 50,
     "block_at": 90,
     "weights": {
      "unread_input": 90
     },
     "forbidden_fields": [
      "is_admin",
      "is_staff",
      "is_superuser",
      "role",
      "permissions"
     ],
     "limits": [
      {
       "name": "signup-ip",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Sign-ups from one address."
      },
      {
       "name": "signup-surge",
       "by": "all",
       "max": 30,
       "window": 3600,
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 168,
       "description": "Sign-ups far above the usual rate."
      }
     ]
    },
    "send_code": {
     "description": "Sending a code by text. Name the phone number's body field in KEY_FIELDS (phone), and list the destinations you serve in key_values, as in {\"phone_prefix\": [\"44\", \"33\"]}, so texts to anywhere else are refused. 1 covers every country that shares the +1 code; list area codes such as 1212 to serve only some of them.",
     "limits": [
      {
       "name": "code-ip",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Codes requested from one address."
      },
      {
       "name": "code-number",
       "by": "phone",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Codes sent to one number: someone flooding one person's phone."
      },
      {
       "name": "code-numbers-per-ip",
       "by": "ip",
       "max": 3,
       "window": 3600,
       "distinct": "phone",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "description": "One address asking for codes to many numbers."
      },
      {
       "name": "code-unverified-ip",
       "by": "ip",
       "max": 3,
       "window": 3600,
       "verdict": "challenge",
       "flag_ttl": 3600,
       "confirmed_by": "code_verified",
       "description": "Codes from one address that are never entered."
      },
      {
       "name": "code-unverified-prefix",
       "by": "phone_prefix",
       "max": 10,
       "window": 3600,
       "verdict": "challenge",
       "passable": true,
       "confirmed_by": "code_verified",
       "min_unconfirmed_ratio": 0.8,
       "description": "Texts to one number range that are almost never entered: SMS pumping, where the range's owner is paid for each text you send. Passable, so pumping can't shut the range for the people in it."
      },
      {
       "name": "code-surge",
       "by": "all",
       "max": 100,
       "window": 3600,
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 168,
       "description": "Codes sent far above the usual rate."
      }
     ]
    },
    "verify_code": {
     "description": "Entering a code. Report code_verified when it's right and wrong_code when it isn't.",
     "limits": [
      {
       "name": "verify-number-failures",
       "by": "phone",
       "max": 5,
       "window": 3600,
       "outcome": "wrong_code",
       "verdict": "challenge",
       "description": "Wrong codes for one number."
      },
      {
       "name": "verify-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 3600,
       "outcome": "wrong_code",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "description": "Wrong codes from one address."
      }
     ]
    },
    "transfer": {
     "description": "Moving money. A burst of the same request in two seconds is a race that tries to spend one balance twice.",
     "limits": [
      {
       "name": "transfer-race",
       "by": "ip",
       "max": 3,
       "window": 2,
       "verdict": "challenge",
       "flag_ttl": 600,
       "description": "Transfers from one address within two seconds."
      },
      {
       "name": "transfer-race-session",
       "by": "session",
       "max": 3,
       "window": 2,
       "verdict": "block",
       "flag_ttl": 600,
       "description": "Transfers from one session within two seconds."
      },
      {
       "name": "transfer-session-day",
       "by": "session",
       "max": 20,
       "window": 86400,
       "verdict": "hold",
       "description": "Transfers from one session in a day."
      }
     ]
    },
    "payout_account": {
     "description": "Adding a place to send money. An account needs trust tier 3 to add one.",
     "min_trust": 3,
     "below_trust": "hold",
     "limits": [
      {
       "name": "payout-account-session",
       "by": "session",
       "max": 3,
       "window": 86400,
       "verdict": "hold",
       "description": "Payout accounts added in one session in a day."
      }
     ]
    },
    "records": {
     "description": "Reading one record at a time. A script walking record numbers reads far more of them than a person does.",
     "limits": [
      {
       "name": "record-harvest",
       "by": "ip_objects",
       "max": 100,
       "window": 600,
       "verdict": "challenge",
       "flag_ttl": 3600,
       "description": "Different records read from one address."
      },
      {
       "name": "record-probe",
       "by": "fingerprint_objects",
       "max": 30,
       "window": 600,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.5,
       "description": "Records one client setup asks for that it can't open."
      },
      {
       "name": "record-missing",
       "by": "ip",
       "max": 3,
       "window": 600,
       "outcome": "not_found",
       "verdict": "challenge",
       "passable": true,
       "description": "One address asking for records that don't exist: someone guessing record numbers. The request after the third is challenged."
      }
     ]
    },
    "payment_webhook": {
     "description": "Calls from your payment processor.",
     "limits": []
    },
    "gateway": {
     "description": "Calls from your messaging gateway.",
     "limits": []
    },
    "unread_session": {
     "description": "Posts to a session or token path with a body Oluso can't read, so a password in it can't be seen.",
     "limits": [
      {
       "name": "unread-session-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 900,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "Posts refused at session and token paths, from one address, with a body Oluso can't read: someone guessing passwords and hiding them."
      },
      {
       "name": "unread-session-ip-rate",
       "by": "ip",
       "max": 600,
       "window": 900,
       "verdict": "challenge",
       "description": "Posts to session and token paths from one address with a body Oluso can't read, refused or not. Raise max if many people behind one address save big sessions."
      },
      {
       "name": "unread-session-client-spread",
       "by": "fingerprint",
       "max": 10,
       "window": 900,
       "distinct": "ip",
       "min_distinct": 10,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.8,
       "description": "One client setup refused at session and token paths from many addresses, nearly every time, with bodies Oluso can't read: a password spray over proxies."
      },
      {
       "name": "unread-session-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.7,
       "description": "Posts with a body Oluso can't read, refused at session and token paths far more than usual, from any address."
      }
     ]
    }
   },
   "global_limits": [
    {
     "name": "not-found-spray",
     "by": "ip",
     "max": 20,
     "window": 600,
     "outcome": "not_found",
     "verdict": "challenge",
     "flag_ttl": 3600,
     "description": "One address asking for many pages that don't exist: a scanner."
    },
    {
     "name": "client-not-found-spread",
     "by": "fingerprint_ips",
     "max": 30,
     "window": 3600,
     "outcome": "not_found",
     "verdict": "challenge",
     "min_failure_ratio": 0.3,
     "description": "One client setup missing pages from many addresses, nearly every time: a scanner on rotating proxies."
    },
    {
     "name": "ip-rate",
     "by": "ip",
     "max": 120,
     "window": 60,
     "verdict": "challenge",
     "passable": true,
     "assets_as_one": 5,
     "description": "Requests per minute from one address, with five images, scripts, or other page assets counting as one. Passable, because a carrier or office address carries many people."
    },
    {
     "name": "many-tools",
     "by": "ip",
     "max": 4,
     "window": 3600,
     "distinct": "fingerprint",
     "outcome": "not_found",
     "verdict": "challenge",
     "flag_ttl": 86400,
     "description": "Several different clients missing pages from one address: one machine running several tools."
    },
    {
     "name": "server-error-spray",
     "by": "ip",
     "max": 10,
     "window": 600,
     "outcome": "error",
     "verdict": "challenge",
     "min_failure_ratio": 0.5,
     "description": "One address causing server errors over and over: someone probing for a weak spot."
    },
    {
     "name": "session-clone",
     "by": "session_clients",
     "max": 1,
     "window": 3600,
     "verdict": "challenge",
     "description": "A signed-in session used by two different programs, such as a cookie copied from a browser into a script."
    }
   ],
   "keys": {
    "phone": {
     "normalize": "digits",
     "description": "The number a code is sent to, in international format. Only its digits count, so +44 7700 900123 and 447700900123 are one number."
    },
    "phone_prefix": {
     "prefix_of": "phone",
     "digits": 4,
     "description": "The number's first four digits: its country code and, for a +1 number, its area code."
    }
   },
   "outcomes": {
    "code_verified": "success",
    "wrong_code": "failure"
   }
  }
 ],
 [
  "bookings",
  "Tickets and bookings: held seats or slots, availability scraping, and card testing.",
  {
   "version": "bookings-template-1",
   "description": "For tickets, tables, rooms, or appointments: seats and slots held and never booked, availability scraping, card testing, and voucher guessing. Starts in shadow mode. Change each route's path to yours, set session_keys to the cookie your framework uses for sessions, and report the outcomes this policy names (the X-Oluso-Outcome header or your adapter's outcome attribute). Then replay your logs with python -m oluso.replay and enforce one route at a time.",
   "mode": "shadow",
   "session_keys": [
    "sessionid"
   ],
   "address_flag_verdict": "challenge",
   "routes": [
    {
     "name": "sign-in",
     "path_prefix": "/login",
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Where your sign-in form posts. Change the path to yours."
    },
    {
     "name": "password-reset",
     "path_prefix": "/password-reset",
     "action": "reset",
     "methods": [
      "POST"
     ],
     "description": "Where a reset request posts."
    },
    {
     "name": "sign-up",
     "path_prefix": "/signup",
     "action": "signup",
     "methods": [
      "POST"
     ],
     "description": "Where your sign-up form posts."
    },
    {
     "name": "send-code",
     "path_prefix": "/codes/send",
     "action": "send_code",
     "methods": [
      "POST"
     ],
     "description": "Where your app asks for a sign-in or verification code."
    },
    {
     "name": "verify-code",
     "path_prefix": "/codes/verify",
     "action": "verify_code",
     "methods": [
      "POST"
     ],
     "description": "Where the code is entered."
    },
    {
     "name": "search",
     "path_prefix": "/availability",
     "action": "search",
     "methods": [
      "GET"
     ],
     "description": "Your availability search."
    },
    {
     "name": "reserve",
     "path_prefix": "/reservations",
     "action": "reserve",
     "methods": [
      "POST"
     ],
     "description": "Where a seat or slot is held before payment."
    },
    {
     "name": "checkout",
     "path_prefix": "/checkout",
     "action": "checkout",
     "methods": [
      "POST"
     ],
     "description": "Where a payment is submitted."
    },
    {
     "name": "redeem",
     "path_prefix": "/redeem",
     "action": "redeem",
     "methods": [
      "POST"
     ],
     "description": "Where a coupon, voucher, or gift card code is applied."
    },
    {
     "name": "decoy",
     "path_prefix": "/admin-backup/",
     "decoy": true,
     "description": "A path no real user visits. Link it from nowhere; anyone who asks for it is scanning."
    },
    {
     "name": "sign-in-guess",
     "path_prefix": "/",
     "path_ends": [
      "login",
      "log-in",
      "log_in",
      "logon",
      "signin",
      "sign-in",
      "sign_in",
      "login_check",
      "wp-login.php",
      "callback/credentials"
     ],
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Sign-in forms Oluso knows by how their path ends, in any folder, with or without an extension such as .php. Once sign-in has your path, delete this route, or keep only the endings your app uses."
    },
    {
     "name": "session-guess",
     "path_prefix": "/",
     "path_ends": [
      "/auth",
      "api/auth",
      "/session",
      "api/session",
      "/sessions",
      "api/sessions",
      "auth/sessions",
      "/token",
      "api/token",
      "auth/token",
      "oauth/token",
      "oauth2/token",
      "connect/token",
      "openid-connect/token",
      "administrator/index.php",
      "/authenticate",
      "api/authenticate",
      "auth/authenticate",
      "user/authenticate",
      "users/authenticate",
      "auth/local",
      "login/*",
      "log-in/*",
      "log_in/*",
      "logon/*",
      "signin/*",
      "sign-in/*",
      "sign_in/*"
     ],
     "fields": [
      "password",
      "passwd",
      "pwd",
      "pass"
     ],
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Sign-ins at paths that end in a word with other uses too, in any folder, or that go on after a word for signing in. Only a request that carries a password counts, so restoring a session or refreshing a token doesn't."
    },
    {
     "name": "unread-sign-in-guess",
     "path_prefix": "/",
     "path_ends": [
      "/authenticate",
      "api/authenticate",
      "auth/authenticate",
      "user/authenticate",
      "users/authenticate",
      "auth/local",
      "login/*",
      "log-in/*",
      "log_in/*",
      "logon/*",
      "signin/*",
      "sign-in/*",
      "sign_in/*"
     ],
     "unread": true,
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Posts in any folder to the paths of session-guess that mean signing in and little else, with a body Oluso can't read. It could hold a password, so it counts as a sign-in. Delete this route when you delete session-guess."
    },
    {
     "name": "unread-guess",
     "path_prefix": "/",
     "path_ends": [
      "/auth",
      "api/auth",
      "/session",
      "api/session",
      "/sessions",
      "api/sessions",
      "auth/sessions",
      "/token",
      "api/token",
      "auth/token",
      "oauth/token",
      "oauth2/token",
      "connect/token",
      "openid-connect/token",
      "administrator/index.php"
     ],
     "unread": true,
     "action": "unread_session",
     "methods": [
      "POST"
     ],
     "description": "Posts to the other paths of session-guess with a body Oluso can't read, so it can't tell whether there's a password in it. Delete this route when you delete session-guess."
    }
   ],
   "actions": {
    "default": {
     "description": "Every route no other action covers.",
     "challenge_at": 60,
     "block_at": 100,
     "limits": [
      {
       "name": "not-found-surge",
       "by": "all",
       "max": 60,
       "window": 600,
       "outcome": "not_found",
       "verdict": "challenge",
       "min_failure_ratio": 0.5,
       "description": "The whole site answering not found far more than usual."
      }
     ]
    },
    "login": {
     "description": "Sign-in. Report failure in the response status (401) or with the outcome header when your form re-renders with 200.",
     "challenge_at": 50,
     "block_at": 90,
     "weights": {
      "unread_input": 90
     },
     "limits": [
      {
       "name": "login-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 900,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "Failed sign-ins from one address."
      },
      {
       "name": "login-ip-burst",
       "by": "ip",
       "max": 30,
       "window": 300,
       "verdict": "challenge",
       "flag_ttl": 3600,
       "passable": true,
       "description": "Sign-in attempts from one address, failed or not."
      },
      {
       "name": "login-ip-pace",
       "by": "ip",
       "max": 5,
       "window": 10,
       "verdict": "challenge",
       "passable": true,
       "people_only": true,
       "description": "Requests to sign in from one address within ten seconds: a script, or many people at once. Every POST under the sign-in path counts, so raise max if a sign-in takes several. Passable, and it sets no flag, because an office can trip it."
      },
      {
       "name": "login-session-pace",
       "by": "session",
       "max": 4,
       "window": 10,
       "verdict": "challenge",
       "flag_ttl": 600,
       "passable": true,
       "people_only": true,
       "description": "Requests to sign in from one session within ten seconds, faster than a person retypes a password. Every POST under the sign-in path counts, so raise max if a sign-in takes several."
      },
      {
       "name": "login-accounts-per-ip",
       "by": "ip",
       "max": 10,
       "window": 3600,
       "distinct": "target",
       "outcome": "failure",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "min_failure_ratio": 0.8,
       "description": "One address failing on many different accounts, nearly every account it tries: credential stuffing."
      },
      {
       "name": "login-client-spread",
       "by": "fingerprint_ips",
       "max": 10,
       "window": 3600,
       "outcome": "failure",
       "verdict": "block",
       "flag_ttl": 3600,
       "min_failure_ratio": 0.8,
       "description": "One client setup failing from many addresses, nearly every time: a password spray over proxies."
      },
      {
       "name": "login-account-spread",
       "by": "target_ips",
       "max": 5,
       "window": 3600,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "One account failing from many addresses."
      },
      {
       "name": "login-account-day",
       "by": "target",
       "max": 20,
       "window": 86400,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "One account failing all day."
      },
      {
       "name": "login-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.7,
       "description": "The whole sign-in form failing far more than usual."
      }
     ]
    },
    "reset": {
     "description": "Password reset requests, which send an email or a text.",
     "challenge_at": 50,
     "block_at": 90,
     "weights": {
      "unread_input": 90
     },
     "limits": [
      {
       "name": "reset-ip",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Reset requests from one address."
      },
      {
       "name": "reset-account",
       "by": "target",
       "max": 3,
       "window": 3600,
       "verdict": "challenge",
       "description": "Reset requests for one account."
      },
      {
       "name": "reset-surge",
       "by": "all",
       "max": 30,
       "window": 3600,
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 168,
       "description": "Reset requests far above the usual rate."
      }
     ]
    },
    "signup": {
     "description": "Account creation. Fields that would make the new account an admin are refused.",
     "challenge_at": 50,
     "block_at": 90,
     "weights": {
      "unread_input": 90
     },
     "forbidden_fields": [
      "is_admin",
      "is_staff",
      "is_superuser",
      "role",
      "permissions"
     ],
     "limits": [
      {
       "name": "signup-ip",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Sign-ups from one address."
      },
      {
       "name": "signup-surge",
       "by": "all",
       "max": 30,
       "window": 3600,
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 168,
       "description": "Sign-ups far above the usual rate."
      }
     ]
    },
    "send_code": {
     "description": "Sending a code by text. Name the phone number's body field in KEY_FIELDS (phone), and list the destinations you serve in key_values, as in {\"phone_prefix\": [\"44\", \"33\"]}, so texts to anywhere else are refused. 1 covers every country that shares the +1 code; list area codes such as 1212 to serve only some of them.",
     "limits": [
      {
       "name": "code-ip",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Codes requested from one address."
      },
      {
       "name": "code-number",
       "by": "phone",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Codes sent to one number: someone flooding one person's phone."
      },
      {
       "name": "code-numbers-per-ip",
       "by": "ip",
       "max": 3,
       "window": 3600,
       "distinct": "phone",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "description": "One address asking for codes to many numbers."
      },
      {
       "name": "code-unverified-ip",
       "by": "ip",
       "max": 3,
       "window": 3600,
       "verdict": "challenge",
       "flag_ttl": 3600,
       "confirmed_by": "code_verified",
       "description": "Codes from one address that are never entered."
      },
      {
       "name": "code-unverified-prefix",
       "by": "phone_prefix",
       "max": 10,
       "window": 3600,
       "verdict": "challenge",
       "passable": true,
       "confirmed_by": "code_verified",
       "min_unconfirmed_ratio": 0.8,
       "description": "Texts to one number range that are almost never entered: SMS pumping, where the range's owner is paid for each text you send. Passable, so pumping can't shut the range for the people in it."
      },
      {
       "name": "code-surge",
       "by": "all",
       "max": 100,
       "window": 3600,
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 168,
       "description": "Codes sent far above the usual rate."
      }
     ]
    },
    "verify_code": {
     "description": "Entering a code. Report code_verified when it's right and wrong_code when it isn't.",
     "limits": [
      {
       "name": "verify-number-failures",
       "by": "phone",
       "max": 5,
       "window": 3600,
       "outcome": "wrong_code",
       "verdict": "challenge",
       "description": "Wrong codes for one number."
      },
      {
       "name": "verify-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 3600,
       "outcome": "wrong_code",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "description": "Wrong codes from one address."
      }
     ]
    },
    "search": {
     "description": "Availability search, which costs more to serve than a page.",
     "limits": [
      {
       "name": "search-ip",
       "by": "ip",
       "max": 60,
       "window": 60,
       "verdict": "challenge",
       "passable": true,
       "description": "Searches per minute from one address."
      },
      {
       "name": "search-session",
       "by": "session",
       "max": 120,
       "window": 600,
       "verdict": "challenge",
       "description": "Searches from one session in ten minutes."
      }
     ]
    },
    "reserve": {
     "description": "Holding a seat or slot. Each hold counts once, and each booked outcome from the same session or address confirms one. Raise max if one purchase covers many holds.",
     "limits": [
      {
       "name": "reserve-session-unbought",
       "by": "session",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "confirmed_by": "booked",
       "description": "Holds in one session that never became a booked seat or slot."
      },
      {
       "name": "reserve-ip-unbought",
       "by": "ip",
       "max": 15,
       "window": 3600,
       "verdict": "challenge",
       "flag_ttl": 3600,
       "confirmed_by": "booked",
       "description": "Holds from one address that never became a purchase."
      },
      {
       "name": "reserve-surge",
       "by": "all",
       "max": 200,
       "window": 600,
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 144,
       "description": "Holds far above the usual rate."
      }
     ]
    },
    "checkout": {
     "description": "Payments. Report card_declined when the processor declines a card and booked when it goes through, with the card's fingerprint from your processor as the card key.",
     "limits": [
      {
       "name": "checkout-session-declines",
       "by": "session",
       "max": 3,
       "window": 3600,
       "outcome": "card_declined",
       "verdict": "challenge",
       "description": "Declined cards in one session."
      },
      {
       "name": "checkout-ip-declines",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "outcome": "card_declined",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "description": "Declined cards from one address."
      },
      {
       "name": "checkout-cards-per-session",
       "by": "session",
       "max": 3,
       "window": 3600,
       "distinct": "card",
       "outcome": "card_declined",
       "verdict": "block",
       "flag_ttl": 3600,
       "description": "Different cards declined in one session: card testing."
      },
      {
       "name": "checkout-cards-per-ip",
       "by": "ip",
       "max": 4,
       "window": 3600,
       "distinct": "card",
       "outcome": "card_declined",
       "verdict": "block",
       "flag_ttl": 3600,
       "description": "Different cards declined from one address."
      },
      {
       "name": "checkout-card-declines",
       "by": "card",
       "max": 3,
       "window": 86400,
       "outcome": "card_declined",
       "verdict": "block",
       "flag_ttl": 86400,
       "description": "One card declined again and again: someone guessing its expiry date or security code."
      },
      {
       "name": "checkout-decline-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "card_declined",
       "verdict": "challenge",
       "min_failure_ratio": 0.5,
       "description": "Payments declined far more than usual across the whole checkout."
      }
     ]
    },
    "redeem": {
     "description": "Applying a code. Report invalid_code when it doesn't exist. Name the code's body field in KEY_FIELDS (code).",
     "limits": [
      {
       "name": "redeem-ip-invalid",
       "by": "ip",
       "max": 10,
       "window": 3600,
       "outcome": "invalid_code",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "description": "Codes from one address that don't exist."
      },
      {
       "name": "redeem-session-invalid",
       "by": "session",
       "max": 5,
       "window": 3600,
       "outcome": "invalid_code",
       "verdict": "challenge",
       "description": "Codes in one session that don't exist."
      },
      {
       "name": "redeem-client-spread",
       "by": "fingerprint_ips",
       "max": 10,
       "window": 3600,
       "outcome": "invalid_code",
       "verdict": "block",
       "flag_ttl": 3600,
       "min_failure_ratio": 0.8,
       "description": "One client setup trying codes from many addresses, nearly all of them wrong: a code guesser on rotating proxies."
      },
      {
       "name": "redeem-code-tries",
       "by": "code",
       "max": 20,
       "window": 3600,
       "verdict": "challenge",
       "description": "One code tried very often. A code shared online draws many people, so this only challenges."
      },
      {
       "name": "redeem-surge",
       "by": "all",
       "max": 50,
       "window": 600,
       "outcome": "invalid_code",
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 144,
       "description": "Wrong codes far above the usual rate."
      }
     ]
    },
    "unread_session": {
     "description": "Posts to a session or token path with a body Oluso can't read, so a password in it can't be seen.",
     "limits": [
      {
       "name": "unread-session-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 900,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "Posts refused at session and token paths, from one address, with a body Oluso can't read: someone guessing passwords and hiding them."
      },
      {
       "name": "unread-session-ip-rate",
       "by": "ip",
       "max": 600,
       "window": 900,
       "verdict": "challenge",
       "description": "Posts to session and token paths from one address with a body Oluso can't read, refused or not. Raise max if many people behind one address save big sessions."
      },
      {
       "name": "unread-session-client-spread",
       "by": "fingerprint",
       "max": 10,
       "window": 900,
       "distinct": "ip",
       "min_distinct": 10,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.8,
       "description": "One client setup refused at session and token paths from many addresses, nearly every time, with bodies Oluso can't read: a password spray over proxies."
      },
      {
       "name": "unread-session-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.7,
       "description": "Posts with a body Oluso can't read, refused at session and token paths far more than usual, from any address."
      }
     ]
    }
   },
   "global_limits": [
    {
     "name": "not-found-spray",
     "by": "ip",
     "max": 20,
     "window": 600,
     "outcome": "not_found",
     "verdict": "challenge",
     "flag_ttl": 3600,
     "description": "One address asking for many pages that don't exist: a scanner."
    },
    {
     "name": "client-not-found-spread",
     "by": "fingerprint_ips",
     "max": 30,
     "window": 3600,
     "outcome": "not_found",
     "verdict": "challenge",
     "min_failure_ratio": 0.3,
     "description": "One client setup missing pages from many addresses, nearly every time: a scanner on rotating proxies."
    },
    {
     "name": "ip-rate",
     "by": "ip",
     "max": 120,
     "window": 60,
     "verdict": "challenge",
     "passable": true,
     "assets_as_one": 5,
     "description": "Requests per minute from one address, with five images, scripts, or other page assets counting as one. Passable, because a carrier or office address carries many people."
    },
    {
     "name": "many-tools",
     "by": "ip",
     "max": 4,
     "window": 3600,
     "distinct": "fingerprint",
     "outcome": "not_found",
     "verdict": "challenge",
     "flag_ttl": 86400,
     "description": "Several different clients missing pages from one address: one machine running several tools."
    },
    {
     "name": "server-error-spray",
     "by": "ip",
     "max": 10,
     "window": 600,
     "outcome": "error",
     "verdict": "challenge",
     "min_failure_ratio": 0.5,
     "description": "One address causing server errors over and over: someone probing for a weak spot."
    },
    {
     "name": "session-clone",
     "by": "session_clients",
     "max": 1,
     "window": 3600,
     "verdict": "challenge",
     "description": "A signed-in session used by two different programs, such as a cookie copied from a browser into a script."
    }
   ],
   "keys": {
    "phone": {
     "normalize": "digits",
     "description": "The number a code is sent to, in international format. Only its digits count, so +44 7700 900123 and 447700900123 are one number."
    },
    "phone_prefix": {
     "prefix_of": "phone",
     "digits": 4,
     "description": "The number's first four digits: its country code and, for a +1 number, its area code."
    },
    "card": {
     "description": "The card fingerprint your payment processor returns."
    },
    "code": {
     "description": "The coupon, voucher, or gift card code."
    }
   },
   "outcomes": {
    "code_verified": "success",
    "wrong_code": "failure",
    "booked": "success",
    "card_declined": "failure",
    "invalid_code": "failure"
   }
  }
 ],
 [
  "content",
  "Publishers and communities: scraping, comment spam, and newsletter abuse.",
  {
   "version": "content-template-1",
   "description": "For a publisher or community: article scraping, comment spam, and newsletter sign-up abuse. Starts in shadow mode. Change each route's path to yours, set session_keys to the cookie your framework uses for sessions, and report the outcomes this policy names (the X-Oluso-Outcome header or your adapter's outcome attribute). Then replay your logs with python -m oluso.replay and enforce one route at a time.",
   "mode": "shadow",
   "session_keys": [
    "sessionid"
   ],
   "address_flag_verdict": "challenge",
   "routes": [
    {
     "name": "sign-in",
     "path_prefix": "/login",
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Where your sign-in form posts. Change the path to yours."
    },
    {
     "name": "password-reset",
     "path_prefix": "/password-reset",
     "action": "reset",
     "methods": [
      "POST"
     ],
     "description": "Where a reset request posts."
    },
    {
     "name": "sign-up",
     "path_prefix": "/signup",
     "action": "signup",
     "methods": [
      "POST"
     ],
     "description": "Where your sign-up form posts."
    },
    {
     "name": "browse",
     "path_prefix": "/articles/",
     "action": "browse",
     "methods": [
      "GET"
     ],
     "description": "Your article pages."
    },
    {
     "name": "search",
     "path_prefix": "/search",
     "action": "search",
     "methods": [
      "GET"
     ],
     "description": "Your search."
    },
    {
     "name": "comment",
     "path_prefix": "/comments",
     "action": "comment",
     "methods": [
      "POST"
     ],
     "description": "Where a comment is posted."
    },
    {
     "name": "subscribe",
     "path_prefix": "/subscribe",
     "action": "subscribe",
     "methods": [
      "POST"
     ],
     "description": "Where someone signs up for your newsletter."
    },
    {
     "name": "decoy",
     "path_prefix": "/admin-backup/",
     "decoy": true,
     "description": "A path no real user visits. Link it from nowhere; anyone who asks for it is scanning."
    },
    {
     "name": "sign-in-guess",
     "path_prefix": "/",
     "path_ends": [
      "login",
      "log-in",
      "log_in",
      "logon",
      "signin",
      "sign-in",
      "sign_in",
      "login_check",
      "wp-login.php",
      "callback/credentials"
     ],
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Sign-in forms Oluso knows by how their path ends, in any folder, with or without an extension such as .php. Once sign-in has your path, delete this route, or keep only the endings your app uses."
    },
    {
     "name": "session-guess",
     "path_prefix": "/",
     "path_ends": [
      "/auth",
      "api/auth",
      "/session",
      "api/session",
      "/sessions",
      "api/sessions",
      "auth/sessions",
      "/token",
      "api/token",
      "auth/token",
      "oauth/token",
      "oauth2/token",
      "connect/token",
      "openid-connect/token",
      "administrator/index.php",
      "/authenticate",
      "api/authenticate",
      "auth/authenticate",
      "user/authenticate",
      "users/authenticate",
      "auth/local",
      "login/*",
      "log-in/*",
      "log_in/*",
      "logon/*",
      "signin/*",
      "sign-in/*",
      "sign_in/*"
     ],
     "fields": [
      "password",
      "passwd",
      "pwd",
      "pass"
     ],
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Sign-ins at paths that end in a word with other uses too, in any folder, or that go on after a word for signing in. Only a request that carries a password counts, so restoring a session or refreshing a token doesn't."
    },
    {
     "name": "unread-sign-in-guess",
     "path_prefix": "/",
     "path_ends": [
      "/authenticate",
      "api/authenticate",
      "auth/authenticate",
      "user/authenticate",
      "users/authenticate",
      "auth/local",
      "login/*",
      "log-in/*",
      "log_in/*",
      "logon/*",
      "signin/*",
      "sign-in/*",
      "sign_in/*"
     ],
     "unread": true,
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Posts in any folder to the paths of session-guess that mean signing in and little else, with a body Oluso can't read. It could hold a password, so it counts as a sign-in. Delete this route when you delete session-guess."
    },
    {
     "name": "unread-guess",
     "path_prefix": "/",
     "path_ends": [
      "/auth",
      "api/auth",
      "/session",
      "api/session",
      "/sessions",
      "api/sessions",
      "auth/sessions",
      "/token",
      "api/token",
      "auth/token",
      "oauth/token",
      "oauth2/token",
      "connect/token",
      "openid-connect/token",
      "administrator/index.php"
     ],
     "unread": true,
     "action": "unread_session",
     "methods": [
      "POST"
     ],
     "description": "Posts to the other paths of session-guess with a body Oluso can't read, so it can't tell whether there's a password in it. Delete this route when you delete session-guess."
    }
   ],
   "actions": {
    "default": {
     "description": "Every route no other action covers.",
     "challenge_at": 60,
     "block_at": 100,
     "limits": [
      {
       "name": "not-found-surge",
       "by": "all",
       "max": 60,
       "window": 600,
       "outcome": "not_found",
       "verdict": "challenge",
       "min_failure_ratio": 0.5,
       "description": "The whole site answering not found far more than usual."
      }
     ]
    },
    "login": {
     "description": "Sign-in. Report failure in the response status (401) or with the outcome header when your form re-renders with 200.",
     "challenge_at": 50,
     "block_at": 90,
     "weights": {
      "unread_input": 90
     },
     "limits": [
      {
       "name": "login-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 900,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "Failed sign-ins from one address."
      },
      {
       "name": "login-ip-burst",
       "by": "ip",
       "max": 30,
       "window": 300,
       "verdict": "challenge",
       "flag_ttl": 3600,
       "passable": true,
       "description": "Sign-in attempts from one address, failed or not."
      },
      {
       "name": "login-ip-pace",
       "by": "ip",
       "max": 5,
       "window": 10,
       "verdict": "challenge",
       "passable": true,
       "people_only": true,
       "description": "Requests to sign in from one address within ten seconds: a script, or many people at once. Every POST under the sign-in path counts, so raise max if a sign-in takes several. Passable, and it sets no flag, because an office can trip it."
      },
      {
       "name": "login-session-pace",
       "by": "session",
       "max": 4,
       "window": 10,
       "verdict": "challenge",
       "flag_ttl": 600,
       "passable": true,
       "people_only": true,
       "description": "Requests to sign in from one session within ten seconds, faster than a person retypes a password. Every POST under the sign-in path counts, so raise max if a sign-in takes several."
      },
      {
       "name": "login-accounts-per-ip",
       "by": "ip",
       "max": 10,
       "window": 3600,
       "distinct": "target",
       "outcome": "failure",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "min_failure_ratio": 0.8,
       "description": "One address failing on many different accounts, nearly every account it tries: credential stuffing."
      },
      {
       "name": "login-client-spread",
       "by": "fingerprint_ips",
       "max": 10,
       "window": 3600,
       "outcome": "failure",
       "verdict": "block",
       "flag_ttl": 3600,
       "min_failure_ratio": 0.8,
       "description": "One client setup failing from many addresses, nearly every time: a password spray over proxies."
      },
      {
       "name": "login-account-spread",
       "by": "target_ips",
       "max": 5,
       "window": 3600,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "One account failing from many addresses."
      },
      {
       "name": "login-account-day",
       "by": "target",
       "max": 20,
       "window": 86400,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "One account failing all day."
      },
      {
       "name": "login-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.7,
       "description": "The whole sign-in form failing far more than usual."
      }
     ]
    },
    "reset": {
     "description": "Password reset requests, which send an email or a text.",
     "challenge_at": 50,
     "block_at": 90,
     "weights": {
      "unread_input": 90
     },
     "limits": [
      {
       "name": "reset-ip",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Reset requests from one address."
      },
      {
       "name": "reset-account",
       "by": "target",
       "max": 3,
       "window": 3600,
       "verdict": "challenge",
       "description": "Reset requests for one account."
      },
      {
       "name": "reset-surge",
       "by": "all",
       "max": 30,
       "window": 3600,
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 168,
       "description": "Reset requests far above the usual rate."
      }
     ]
    },
    "signup": {
     "description": "Account creation. Fields that would make the new account an admin are refused.",
     "challenge_at": 50,
     "block_at": 90,
     "weights": {
      "unread_input": 90
     },
     "forbidden_fields": [
      "is_admin",
      "is_staff",
      "is_superuser",
      "role",
      "permissions"
     ],
     "limits": [
      {
       "name": "signup-ip",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Sign-ups from one address."
      },
      {
       "name": "signup-surge",
       "by": "all",
       "max": 30,
       "window": 3600,
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 168,
       "description": "Sign-ups far above the usual rate."
      }
     ]
    },
    "browse": {
     "description": "Reading article. Pages count by path, so names in the address (/blue-shirt) count as well as numbers.",
     "limits": [
      {
       "name": "browse-pages-per-ip",
       "by": "ip",
       "max": 300,
       "window": 600,
       "distinct": "path",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "passable": true,
       "description": "Different article pages read from one address in ten minutes. Passable, since many people can share an address."
      },
      {
       "name": "browse-pages-per-session",
       "by": "session",
       "max": 500,
       "window": 3600,
       "distinct": "path",
       "verdict": "challenge",
       "description": "Different article pages read in one session in an hour: a signed-in scraper that changes address."
      }
     ]
    },
    "search": {
     "description": "Search, which costs more to serve than a page.",
     "limits": [
      {
       "name": "search-ip",
       "by": "ip",
       "max": 60,
       "window": 60,
       "verdict": "challenge",
       "passable": true,
       "description": "Searches per minute from one address."
      },
      {
       "name": "search-session",
       "by": "session",
       "max": 120,
       "window": 600,
       "verdict": "challenge",
       "description": "Searches from one session in ten minutes."
      }
     ]
    },
    "comment": {
     "description": "Posting a comment.",
     "limits": [
      {
       "name": "comment-session",
       "by": "session",
       "max": 5,
       "window": 600,
       "verdict": "challenge",
       "description": "Comments from one session in ten minutes."
      },
      {
       "name": "comment-ip",
       "by": "ip",
       "max": 10,
       "window": 600,
       "verdict": "challenge",
       "passable": true,
       "description": "Comments from one address in ten minutes."
      }
     ]
    },
    "subscribe": {
     "description": "Newsletter sign-ups, which bots fill with other people's addresses.",
     "limits": [
      {
       "name": "subscribe-ip",
       "by": "ip",
       "max": 3,
       "window": 3600,
       "verdict": "challenge",
       "description": "Sign-ups from one address in an hour."
      },
      {
       "name": "subscribe-surge",
       "by": "all",
       "max": 50,
       "window": 3600,
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 168,
       "description": "Sign-ups far above the usual rate."
      }
     ]
    },
    "unread_session": {
     "description": "Posts to a session or token path with a body Oluso can't read, so a password in it can't be seen.",
     "limits": [
      {
       "name": "unread-session-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 900,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "Posts refused at session and token paths, from one address, with a body Oluso can't read: someone guessing passwords and hiding them."
      },
      {
       "name": "unread-session-ip-rate",
       "by": "ip",
       "max": 600,
       "window": 900,
       "verdict": "challenge",
       "description": "Posts to session and token paths from one address with a body Oluso can't read, refused or not. Raise max if many people behind one address save big sessions."
      },
      {
       "name": "unread-session-client-spread",
       "by": "fingerprint",
       "max": 10,
       "window": 900,
       "distinct": "ip",
       "min_distinct": 10,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.8,
       "description": "One client setup refused at session and token paths from many addresses, nearly every time, with bodies Oluso can't read: a password spray over proxies."
      },
      {
       "name": "unread-session-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.7,
       "description": "Posts with a body Oluso can't read, refused at session and token paths far more than usual, from any address."
      }
     ]
    }
   },
   "global_limits": [
    {
     "name": "not-found-spray",
     "by": "ip",
     "max": 20,
     "window": 600,
     "outcome": "not_found",
     "verdict": "challenge",
     "flag_ttl": 3600,
     "description": "One address asking for many pages that don't exist: a scanner."
    },
    {
     "name": "client-not-found-spread",
     "by": "fingerprint_ips",
     "max": 30,
     "window": 3600,
     "outcome": "not_found",
     "verdict": "challenge",
     "min_failure_ratio": 0.3,
     "description": "One client setup missing pages from many addresses, nearly every time: a scanner on rotating proxies."
    },
    {
     "name": "ip-rate",
     "by": "ip",
     "max": 120,
     "window": 60,
     "verdict": "challenge",
     "passable": true,
     "assets_as_one": 5,
     "description": "Requests per minute from one address, with five images, scripts, or other page assets counting as one. Passable, because a carrier or office address carries many people."
    },
    {
     "name": "many-tools",
     "by": "ip",
     "max": 4,
     "window": 3600,
     "distinct": "fingerprint",
     "outcome": "not_found",
     "verdict": "challenge",
     "flag_ttl": 86400,
     "description": "Several different clients missing pages from one address: one machine running several tools."
    },
    {
     "name": "server-error-spray",
     "by": "ip",
     "max": 10,
     "window": 600,
     "outcome": "error",
     "verdict": "challenge",
     "min_failure_ratio": 0.5,
     "description": "One address causing server errors over and over: someone probing for a weak spot."
    },
    {
     "name": "session-clone",
     "by": "session_clients",
     "max": 1,
     "window": 3600,
     "verdict": "challenge",
     "description": "A signed-in session used by two different programs, such as a cookie copied from a browser into a script."
    }
   ]
  }
 ],
 [
  "wordpress",
  "WordPress sites: sign-in guessing, comment spam, XML-RPC, and author lists.",
  {
   "version": "wordpress-template-1",
   "description": "For a WordPress site: password guessing, reset and sign-up abuse, comment spam, XML-RPC, and scripts that collect authors' sign-in names. Starts in shadow mode. The paths and cookies are WordPress's own. If WordPress is in a folder such as /blog/, put the folder in front of each path. The WordPress plugin reports the outcomes this policy names. Then replay your logs with python -m oluso.replay and enforce one route at a time.",
   "mode": "shadow",
   "session_keys": [
    "wordpress_logged_in_*"
   ],
   "address_flag_verdict": "challenge",
   "routes": [
    {
     "name": "sign-in",
     "path_prefix": "/wp-login.php",
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Sign-in, lost password, and registration, which all post here with a different ?action=."
    },
    {
     "name": "comment",
     "path_prefix": "/wp-comments-post.php",
     "action": "comment",
     "methods": [
      "POST"
     ],
     "description": "Where a comment is posted."
    },
    {
     "name": "sign-in-page",
     "path_prefix": "/wp-login.php",
     "action": "default",
     "description": "The sign-in page itself, and the links WordPress emails for a new password."
    },
    {
     "name": "admin-ajax",
     "path_prefix": "/wp-admin/admin-ajax.php",
     "action": "ajax",
     "description": "Calls that themes and plugins make from the pages readers open."
    },
    {
     "name": "save-post-classic",
     "path_prefix": "/wp-admin/post.php",
     "action": "edit",
     "methods": [
      "POST",
      "PUT",
      "PATCH"
     ],
     "cookies": [
      "wordpress_logged_in_*"
     ],
     "description": "Where the editor saves a post in the classic editor. Only for a request with the cookie of someone who is signed in, because an editor may write what counts as an attack from anyone else."
    },
    {
     "name": "admin",
     "path_prefix": "/wp-admin/",
     "action": "default",
     "description": "The dashboard."
    },
    {
     "name": "xmlrpc",
     "path_prefix": "/xmlrpc.php",
     "action": "xmlrpc",
     "description": "The old remote API. Most sites don't need it. If nothing you use calls it, turn it off in your web server."
    },
    {
     "name": "current-user",
     "path_prefix": "/wp-json/wp/v2/users/me",
     "action": "default",
     "description": "Who is signed in, which themes and the editor ask often."
    },
    {
     "name": "user-list",
     "path_prefix": "/wp-json/wp/v2/users",
     "action": "users",
     "description": "The REST API's list of authors, which gives away sign-in names."
    },
    {
     "name": "save-post",
     "path_prefix": "/wp-json/wp/v2/posts",
     "action": "edit",
     "methods": [
      "POST",
      "PUT",
      "PATCH"
     ],
     "cookies": [
      "wordpress_logged_in_*"
     ],
     "description": "Where the editor saves a post. Only for a request with the cookie of someone who is signed in, because an editor may write what counts as an attack from anyone else."
    },
    {
     "name": "save-page",
     "path_prefix": "/wp-json/wp/v2/pages",
     "action": "edit",
     "methods": [
      "POST",
      "PUT",
      "PATCH"
     ],
     "cookies": [
      "wordpress_logged_in_*"
     ],
     "description": "Where the editor saves a page. Only for a request with the cookie of someone who is signed in, because an editor may write what counts as an attack from anyone else."
    },
    {
     "name": "rest-api",
     "path_prefix": "/wp-json/",
     "action": "default",
     "description": "The REST API, which the block editor, embeds, and many plugins call."
    },
    {
     "name": "uploads",
     "path_prefix": "/wp-content/uploads/",
     "action": "default",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "Files readers open, such as PDFs. A POST here still counts as scanning, and so does any request for a server script, such as x.php or x.phtml/a.png. Turn PHP off for this folder in your web server."
    },
    {
     "name": "plugin-version",
     "path_prefix": "/{content}/plugins/{plugin}/readme.txt",
     "action": "default",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "A plugin's version notes, which readers never open and scanners read to find old versions. {content} stands for wp-content, so that the route doesn't make the path one of the site's own: it still counts as scanning."
    },
    {
     "name": "plugin-changes",
     "path_prefix": "/{content}/plugins/{plugin}/changelog.txt",
     "action": "default",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "A plugin's version notes, which readers never open and scanners read to find old versions. {content} stands for wp-content, so that the route doesn't make the path one of the site's own: it still counts as scanning."
    },
    {
     "name": "theme-version",
     "path_prefix": "/{content}/themes/{theme}/readme.txt",
     "action": "default",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "A theme's version notes, which readers never open and scanners read to find old versions. {content} stands for wp-content, so that the route doesn't make the path one of the site's own: it still counts as scanning."
    },
    {
     "name": "plugin-scripts",
     "path_prefix": "/wp-content/plugins/{plugin}/{file}.php",
     "action": "site_scripts",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "A plugin's PHP files. A page may load a few, and scanners ask for them to find a plugin with a known hole. If a program of yours calls one, such as a scheduled job, add a route for the file before this one."
    },
    {
     "name": "plugin-scripts-2",
     "path_prefix": "/wp-content/plugins/{plugin}/{folder_1}/{file}.php",
     "action": "site_scripts",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "The same, for a file 2 levels down."
    },
    {
     "name": "plugin-scripts-3",
     "path_prefix": "/wp-content/plugins/{plugin}/{folder_1}/{folder_2}/{file}.php",
     "action": "site_scripts",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "The same, for a file 3 levels down."
    },
    {
     "name": "plugin-scripts-4",
     "path_prefix": "/wp-content/plugins/{plugin}/{folder_1}/{folder_2}/{folder_3}/{file}.php",
     "action": "site_scripts",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "The same, for a file 4 levels down."
    },
    {
     "name": "plugin-scripts-5",
     "path_prefix": "/wp-content/plugins/{plugin}/{folder_1}/{folder_2}/{folder_3}/{folder_4}/{file}.php",
     "action": "site_scripts",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "The same, for a file 5 levels down."
    },
    {
     "name": "theme-scripts",
     "path_prefix": "/wp-content/themes/{theme}/{file}.php",
     "action": "site_scripts",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "A theme's PHP files. A page may load a few, and scanners ask for them to find a theme with a known hole. If a program of yours calls one, such as a scheduled job, add a route for the file before this one."
    },
    {
     "name": "theme-scripts-2",
     "path_prefix": "/wp-content/themes/{theme}/{folder_1}/{file}.php",
     "action": "site_scripts",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "The same, for a file 2 levels down."
    },
    {
     "name": "theme-scripts-3",
     "path_prefix": "/wp-content/themes/{theme}/{folder_1}/{folder_2}/{file}.php",
     "action": "site_scripts",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "The same, for a file 3 levels down."
    },
    {
     "name": "theme-scripts-4",
     "path_prefix": "/wp-content/themes/{theme}/{folder_1}/{folder_2}/{folder_3}/{file}.php",
     "action": "site_scripts",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "The same, for a file 4 levels down."
    },
    {
     "name": "theme-scripts-5",
     "path_prefix": "/wp-content/themes/{theme}/{folder_1}/{folder_2}/{folder_3}/{folder_4}/{file}.php",
     "action": "site_scripts",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "The same, for a file 5 levels down."
    },
    {
     "name": "core-php",
     "path_prefix": "/wp-includes/js/{file}.php",
     "action": "site_scripts",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "PHP files among WordPress's own scripts. An editor's page loads one."
    },
    {
     "name": "core-php-2",
     "path_prefix": "/wp-includes/js/{folder_1}/{file}.php",
     "action": "site_scripts",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "The same, for a file 2 levels down."
    },
    {
     "name": "plugin-files",
     "path_prefix": "/wp-content/plugins/",
     "action": "site_files",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "Files that a plugin's pages load in the reader's browser, such as a PDF viewer, a search script, or an animation. A POST here still counts as scanning. If a plugin's pages post to a file of its own, add a route for the file."
    },
    {
     "name": "theme-files",
     "path_prefix": "/wp-content/themes/",
     "action": "site_files",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "Files that a theme's pages load in the reader's browser, such as a PDF viewer, a search script, or an animation. A POST here still counts as scanning. If a plugin's pages post to a file of its own, add a route for the file."
    },
    {
     "name": "core-scripts",
     "path_prefix": "/wp-includes/js/",
     "action": "site_files",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "Files that WordPress's own scripts load. The rest of /wp-includes/ still counts as scanning, except page assets."
    },
    {
     "name": "current-user-index",
     "path_prefix": "/index.php/wp-json/wp/v2/users/me",
     "action": "default",
     "description": "current-user, on a site whose permalinks start with /index.php/."
    },
    {
     "name": "user-list-index",
     "path_prefix": "/index.php/wp-json/wp/v2/users",
     "action": "users",
     "description": "user-list, on a site whose permalinks start with /index.php/."
    },
    {
     "name": "save-post-index",
     "path_prefix": "/index.php/wp-json/wp/v2/posts",
     "action": "edit",
     "methods": [
      "POST",
      "PUT",
      "PATCH"
     ],
     "cookies": [
      "wordpress_logged_in_*"
     ],
     "description": "save-post, on a site whose permalinks start with /index.php/."
    },
    {
     "name": "save-page-index",
     "path_prefix": "/index.php/wp-json/wp/v2/pages",
     "action": "edit",
     "methods": [
      "POST",
      "PUT",
      "PATCH"
     ],
     "cookies": [
      "wordpress_logged_in_*"
     ],
     "description": "save-page, on a site whose permalinks start with /index.php/."
    },
    {
     "name": "rest-api-index",
     "path_prefix": "/index.php/wp-json/",
     "action": "default",
     "description": "rest-api, on a site whose permalinks start with /index.php/."
    },
    {
     "name": "decoy",
     "path_prefix": "/admin-backup/",
     "decoy": true,
     "description": "A path no real user visits. Link it from nowhere; anyone who asks for it is scanning."
    },
    {
     "name": "rest-sign-in-guess",
     "path_prefix": "/wp-json/",
     "action": "login",
     "methods": [
      "POST"
     ],
     "path_ends": [
      "login",
      "log-in",
      "log_in",
      "logon",
      "signin",
      "sign-in",
      "sign_in",
      "login_check",
      "wp-login.php",
      "callback/credentials"
     ],
     "description": "Sign-ins that a plugin or theme adds to the REST API, known by how their path ends."
    },
    {
     "name": "rest-session-guess",
     "path_prefix": "/wp-json/",
     "action": "login",
     "methods": [
      "POST"
     ],
     "path_ends": [
      "token",
      "auth",
      "authenticate",
      "session",
      "sessions"
     ],
     "fields": [
      "password",
      "passwd",
      "pwd",
      "pass"
     ],
     "description": "The same, at a path that ends in a word with other uses too, such as /wp-json/jwt-auth/v1/token. Only a request that carries a password counts."
    },
    {
     "name": "rest-sign-in-guess-index",
     "path_prefix": "/index.php/wp-json/",
     "action": "login",
     "methods": [
      "POST"
     ],
     "path_ends": [
      "login",
      "log-in",
      "log_in",
      "logon",
      "signin",
      "sign-in",
      "sign_in",
      "login_check",
      "wp-login.php",
      "callback/credentials"
     ],
     "description": "rest-sign-in-guess, on a site whose permalinks start with /index.php/."
    },
    {
     "name": "rest-session-guess-index",
     "path_prefix": "/index.php/wp-json/",
     "action": "login",
     "methods": [
      "POST"
     ],
     "path_ends": [
      "token",
      "auth",
      "authenticate",
      "session",
      "sessions"
     ],
     "fields": [
      "password",
      "passwd",
      "pwd",
      "pass"
     ],
     "description": "rest-session-guess, on a site whose permalinks start with /index.php/."
    },
    {
     "name": "sign-in-guess",
     "path_prefix": "/",
     "path_ends": [
      "login",
      "log-in",
      "log_in",
      "logon",
      "signin",
      "sign-in",
      "sign_in",
      "login_check",
      "wp-login.php",
      "callback/credentials"
     ],
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Sign-in forms Oluso knows by how their path ends, in any folder, with or without an extension such as .php. Once sign-in has your path, delete this route, or keep only the endings your app uses."
    },
    {
     "name": "session-guess",
     "path_prefix": "/",
     "path_ends": [
      "/auth",
      "api/auth",
      "/session",
      "api/session",
      "/sessions",
      "api/sessions",
      "auth/sessions",
      "/token",
      "api/token",
      "auth/token",
      "oauth/token",
      "oauth2/token",
      "connect/token",
      "openid-connect/token",
      "administrator/index.php",
      "/authenticate",
      "api/authenticate",
      "auth/authenticate",
      "user/authenticate",
      "users/authenticate",
      "auth/local",
      "login/*",
      "log-in/*",
      "log_in/*",
      "logon/*",
      "signin/*",
      "sign-in/*",
      "sign_in/*"
     ],
     "fields": [
      "password",
      "passwd",
      "pwd",
      "pass"
     ],
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Sign-ins at paths that end in a word with other uses too, in any folder, or that go on after a word for signing in. Only a request that carries a password counts, so restoring a session or refreshing a token doesn't."
    },
    {
     "name": "unread-sign-in-guess",
     "path_prefix": "/",
     "path_ends": [
      "/authenticate",
      "api/authenticate",
      "auth/authenticate",
      "user/authenticate",
      "users/authenticate",
      "auth/local",
      "login/*",
      "log-in/*",
      "log_in/*",
      "logon/*",
      "signin/*",
      "sign-in/*",
      "sign_in/*"
     ],
     "unread": true,
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Posts in any folder to the paths of session-guess that mean signing in and little else, with a body Oluso can't read. It could hold a password, so it counts as a sign-in. Delete this route when you delete session-guess."
    },
    {
     "name": "unread-guess",
     "path_prefix": "/",
     "path_ends": [
      "/auth",
      "api/auth",
      "/session",
      "api/session",
      "/sessions",
      "api/sessions",
      "auth/sessions",
      "/token",
      "api/token",
      "auth/token",
      "oauth/token",
      "oauth2/token",
      "connect/token",
      "openid-connect/token",
      "administrator/index.php"
     ],
     "unread": true,
     "action": "unread_session",
     "methods": [
      "POST"
     ],
     "description": "Posts to the other paths of session-guess with a body Oluso can't read, so it can't tell whether there's a password in it. Delete this route when you delete session-guess."
    }
   ],
   "actions": {
    "default": {
     "description": "Every route no other action covers.",
     "challenge_at": 60,
     "block_at": 100,
     "limits": [
      {
       "name": "not-found-surge",
       "by": "all",
       "max": 60,
       "window": 600,
       "outcome": "not_found",
       "verdict": "challenge",
       "min_failure_ratio": 0.5,
       "description": "The whole site answering not found far more than usual."
      }
     ]
    },
    "login": {
     "description": "Sign-in, lost password, and registration. WordPress shows the form again with a 200 when a sign-in fails, so report failure with the outcome, as the WordPress plugin does. Outside the plugin, set TARGET_FIELDS to log, user_login, username, and email.",
     "challenge_at": 50,
     "block_at": 90,
     "weights": {
      "unread_input": 50
     },
     "limits": [
      {
       "name": "login-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 900,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "Failed sign-ins from one address."
      },
      {
       "name": "login-ip-burst",
       "by": "ip",
       "max": 30,
       "window": 300,
       "verdict": "challenge",
       "flag_ttl": 3600,
       "passable": true,
       "description": "Sign-in attempts from one address, failed or not."
      },
      {
       "name": "login-ip-pace",
       "by": "ip",
       "max": 5,
       "window": 10,
       "verdict": "challenge",
       "passable": true,
       "people_only": true,
       "description": "Requests to sign in from one address within ten seconds: a script, or many people at once. Every POST under the sign-in path counts, so raise max if a sign-in takes several. Passable, and it sets no flag, because an office can trip it."
      },
      {
       "name": "login-session-pace",
       "by": "session",
       "max": 4,
       "window": 10,
       "verdict": "challenge",
       "flag_ttl": 600,
       "passable": true,
       "people_only": true,
       "description": "Requests to sign in from one session within ten seconds, faster than a person retypes a password. Every POST under the sign-in path counts, so raise max if a sign-in takes several."
      },
      {
       "name": "login-accounts-per-ip",
       "by": "ip",
       "max": 10,
       "window": 3600,
       "distinct": "target",
       "outcome": "failure",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "min_failure_ratio": 0.8,
       "description": "One address failing on many different accounts, nearly every account it tries: credential stuffing."
      },
      {
       "name": "login-client-spread",
       "by": "fingerprint_ips",
       "max": 10,
       "window": 3600,
       "outcome": "failure",
       "verdict": "block",
       "flag_ttl": 3600,
       "min_failure_ratio": 0.8,
       "description": "One client setup failing from many addresses, nearly every time: a password spray over proxies."
      },
      {
       "name": "login-account-spread",
       "by": "target_ips",
       "max": 5,
       "window": 3600,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "One account failing from many addresses."
      },
      {
       "name": "login-account-day",
       "by": "target",
       "max": 20,
       "window": 86400,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "One account failing all day."
      },
      {
       "name": "login-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.7,
       "description": "The whole sign-in form failing far more than usual."
      },
      {
       "name": "login-names-per-ip",
       "by": "ip",
       "max": 60,
       "window": 3600,
       "distinct": "target",
       "verdict": "challenge",
       "passable": true,
       "description": "One address naming many accounts, whatever the answer: reset emails sent to a list of names, sign-ups in bulk, or stuffing that nothing reports as failed. Passable, because an office shares an address."
      },
      {
       "name": "login-account-hour",
       "by": "target",
       "max": 15,
       "window": 3600,
       "verdict": "challenge",
       "passable": true,
       "description": "Sign-ins and reset emails for one account in an hour: someone flooding one person's inbox. Passable, so the owner still gets in."
      }
     ],
     "forbidden_fields": [
      "wp_capabilities",
      "wp_user_level"
     ]
    },
    "comment": {
     "description": "Posting a comment.",
     "limits": [
      {
       "name": "comment-session",
       "by": "session",
       "max": 5,
       "window": 600,
       "verdict": "challenge",
       "description": "Comments from one session in ten minutes."
      },
      {
       "name": "comment-ip",
       "by": "ip",
       "max": 10,
       "window": 600,
       "verdict": "challenge",
       "passable": true,
       "description": "Comments from one address in ten minutes."
      }
     ]
    },
    "ajax": {
     "description": "Calls from themes and plugins. A page can make many, so there's no limit of its own. A page builder saves a whole page in one call, with more fields than Oluso reads, so that counts for little here.",
     "weights": {
      "unread_input": 5
     },
     "limits": []
    },
    "edit": {
     "description": "Saving a post or page, for a request that names the cookie of someone who is signed in. A post about SQL holds SQL, and a page with an embed holds a script, so those count for little here. Nothing says that the cookie is real, so a link to a local address still blocks the save; see edit_verified. A route with this action needs cookies, as save-post has. For a custom post type, copy that route.",
     "weights": {
      "sql_injection": 20,
      "command_injection": 20,
      "injection_probe": 10,
      "sql_probe": 0,
      "internal_url_mention": 0
     },
     "limits": [
      {
       "name": "edit-ip-refused",
       "by": "ip",
       "max": 20,
       "window": 600,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "Saves from one address that WordPress refuses: someone with a made-up cookie. An editor who is signed out while a page is open sends one a minute."
      }
     ]
    },
    "edit_verified": {
     "description": "Saving what an editor writes, once WordPress says that the sign-in is real and that the person can write posts. The WordPress plugin asks, and names this action for posts, pages, patterns, templates, products, and the classic editor's autosaves. A guide to a router may link to 192.168.1.1 here. Don't give this action to a route, because a route can't tell a real sign-in from a made-up one.",
     "weights": {
      "sql_injection": 20,
      "command_injection": 20,
      "injection_probe": 10,
      "sql_probe": 0,
      "internal_url_mention": 0,
      "single_label_url": 0,
      "ip_literal_url": 0,
      "open_redirector": 0,
      "unread_input": 5
     },
     "disabled": [
      "internal_url",
      "script_injection"
     ],
     "limits": []
    },
    "site_files": {
     "description": "Files of plugins, themes, and WordPress itself that aren't PHP, and PHP files deeper than the routes for them reach.",
     "limits": [
      {
       "name": "site-files-missing",
       "by": "ip",
       "max": 10,
       "window": 3600,
       "distinct": "path",
       "outcome": "not_found",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "min_failure_ratio": 0.8,
       "passable": true,
       "description": "Different files that don't exist, asked for from one address, and hardly any that do: someone guessing which plugins the site has. Passable, because a page can point at missing files too."
      }
     ]
    },
    "site_scripts": {
     "description": "PHP files of plugins, themes, and WordPress itself. A reader's browser may load a few. One oddity is enough for a challenge here, such as a script's user agent or a missing header. A stray quote in a search, a double slash in a theme's link, and Tor each count for less than that.",
     "challenge_at": 25,
     "weights": {
      "sql_probe": 20,
      "path_variant": 20,
      "tor": 20
     },
     "limits": [
      {
       "name": "site-scripts-missing",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "distinct": "path",
       "outcome": "not_found",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "passable": true,
       "description": "Different PHP files that don't exist, asked for from one address: someone guessing which plugins the site has. Passable, because an office shares an address."
      },
      {
       "name": "site-scripts-walked",
       "by": "ip",
       "max": 10,
       "window": 3600,
       "distinct": "path",
       "verdict": "challenge",
       "passable": true,
       "description": "Different PHP files asked for from one address, whatever the site answered. Every reader loads the same few, so a shared address doesn't add up. Passable, in case your pages load more."
      }
     ]
    },
    "page_password": {
     "description": "Opening a page that has a password, which posts to /wp-login.php?action=postpass. Its visitors share one password and have no account, so a class can open it together. The path can't tell it from a sign-in, so the WordPress plugin names this action.",
     "limits": [
      {
       "name": "page-password-ip",
       "by": "ip",
       "max": 60,
       "window": 300,
       "verdict": "challenge",
       "passable": true,
       "description": "Tries from one address in five minutes. Passable, and it sets no flag, because a school shares an address."
      }
     ]
    },
    "mixed_form": {
     "description": "A request that is two things at once: a WooCommerce sign-in, reset, or registration form together with a saved card, a comment, or a REST call, or a REST call named with ?rest_route= at the address of another page. WordPress may act on both, and each has limits that the other's action lacks. No page sends one, so it's refused. The WordPress plugin names this action.",
     "challenge_at": 0,
     "block_at": 0,
     "limits": []
    },
    "xmlrpc": {
     "description": "XML-RPC, which attackers use to guess passwords and to send pingbacks at other sites. Its callers are programs, and no program solves a challenge, so each limit stops them.",
     "limits": [
      {
       "name": "xmlrpc-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 3600,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "Failed sign-ins over XML-RPC from one address."
      },
      {
       "name": "xmlrpc-ip-rate",
       "by": "ip",
       "max": 60,
       "window": 300,
       "verdict": "challenge",
       "description": "Calls from one address in five minutes."
      },
      {
       "name": "xmlrpc-failure-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.7,
       "description": "XML-RPC sign-ins failing far more than usual, from many addresses."
      },
      {
       "name": "xmlrpc-surge",
       "by": "all",
       "max": 300,
       "window": 600,
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 144,
       "description": "Calls far above the usual rate: a pingback flood that uses your site against another."
      }
     ]
    },
    "users": {
     "description": "Reading author records. The editor reads a few, and a script that collects sign-in names walks their numbers or the list's pages. A single page of the list looks like anyone's, so to hide it, turn it off in WordPress for visitors who aren't signed in.",
     "limits": [
      {
       "name": "users-refused",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "distinct": "path",
       "outcome": "failure",
       "verdict": "challenge",
       "description": "Different author records one address may not read."
      },
      {
       "name": "users-missing",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "distinct": "path",
       "outcome": "not_found",
       "verdict": "challenge",
       "description": "Different author records that don't exist, asked for from one address."
      },
      {
       "name": "users-read",
       "by": "ip",
       "max": 30,
       "window": 600,
       "distinct": "path",
       "verdict": "challenge",
       "passable": true,
       "description": "Different author records read from one address in ten minutes. Passable, because a newsroom shares an address."
      },
      {
       "name": "users-rate",
       "by": "ip",
       "max": 100,
       "window": 600,
       "verdict": "challenge",
       "passable": true,
       "description": "Requests for authors from one address in ten minutes, whatever they name. A script that walks the list with ?page= or ?include= stays on one path."
      }
     ]
    },
    "unread_session": {
     "description": "Posts to a session or token path with a body Oluso can't read, so a password in it can't be seen.",
     "limits": [
      {
       "name": "unread-session-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 900,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "Posts refused at session and token paths, from one address, with a body Oluso can't read: someone guessing passwords and hiding them."
      },
      {
       "name": "unread-session-ip-rate",
       "by": "ip",
       "max": 600,
       "window": 900,
       "verdict": "challenge",
       "description": "Posts to session and token paths from one address with a body Oluso can't read, refused or not. Raise max if many people behind one address save big sessions."
      },
      {
       "name": "unread-session-client-spread",
       "by": "fingerprint",
       "max": 10,
       "window": 900,
       "distinct": "ip",
       "min_distinct": 10,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.8,
       "description": "One client setup refused at session and token paths from many addresses, nearly every time, with bodies Oluso can't read: a password spray over proxies."
      },
      {
       "name": "unread-session-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.7,
       "description": "Posts with a body Oluso can't read, refused at session and token paths far more than usual, from any address."
      }
     ]
    }
   },
   "global_limits": [
    {
     "name": "not-found-spray",
     "by": "ip",
     "max": 20,
     "window": 600,
     "outcome": "not_found",
     "verdict": "challenge",
     "flag_ttl": 3600,
     "description": "One address asking for many pages that don't exist: a scanner."
    },
    {
     "name": "client-not-found-spread",
     "by": "fingerprint_ips",
     "max": 30,
     "window": 3600,
     "outcome": "not_found",
     "verdict": "challenge",
     "min_failure_ratio": 0.3,
     "description": "One client setup missing pages from many addresses, nearly every time: a scanner on rotating proxies."
    },
    {
     "name": "ip-rate",
     "by": "ip",
     "max": 120,
     "window": 60,
     "verdict": "challenge",
     "passable": true,
     "assets_as_one": 5,
     "description": "Requests per minute from one address, with five images, scripts, or other page assets counting as one. Passable, because a carrier or office address carries many people."
    },
    {
     "name": "many-tools",
     "by": "ip",
     "max": 4,
     "window": 3600,
     "distinct": "fingerprint",
     "outcome": "not_found",
     "verdict": "challenge",
     "flag_ttl": 86400,
     "description": "Several different clients missing pages from one address: one machine running several tools."
    },
    {
     "name": "server-error-spray",
     "by": "ip",
     "max": 10,
     "window": 600,
     "outcome": "error",
     "verdict": "challenge",
     "min_failure_ratio": 0.5,
     "description": "One address causing server errors over and over: someone probing for a weak spot."
    },
    {
     "name": "session-clone",
     "by": "session_clients",
     "max": 2,
     "window": 3600,
     "verdict": "challenge",
     "passable": true,
     "description": "A signed-in session used by three different programs, such as a cookie copied from a browser into scripts. The second is WordPress itself: Site Health and the file editor call the site with the signed-in person's cookies. Passable, because a designer who previews phones in a browser's developer tools changes programs too. A script can't open the puzzle."
    },
    {
     "name": "session-clone-many",
     "by": "session_clients",
     "max": 12,
     "window": 3600,
     "verdict": "block",
     "description": "A signed-in session used by more programs than a browser's developer tools offer devices: a copied cookie sent from many tools, or from one that keeps changing its name. A solved puzzle doesn't lift this. It lifts by itself once the past hour holds 12 or fewer."
    },
    {
     "name": "sign-in-failures-ip",
     "by": "ip",
     "max": 10,
     "window": 900,
     "outcome": "sign_in_failed",
     "verdict": "challenge",
     "passable": true,
     "description": "Failed sign-ins from one address where no route expects one, such as admin-ajax.php. Passable, because an office can share the address."
    },
    {
     "name": "sign-in-failures-ip-many",
     "by": "ip",
     "max": 30,
     "window": 3600,
     "outcome": "sign_in_failed",
     "verdict": "challenge",
     "flag_ttl": 3600,
     "min_failure_ratio": 0.5,
     "description": "The same, past what a shared address sees, when little else comes from it."
    },
    {
     "name": "sign-in-failures-spread",
     "by": "fingerprint_ips",
     "max": 10,
     "window": 3600,
     "outcome": "sign_in_failed",
     "verdict": "challenge",
     "flag_ttl": 3600,
     "min_failure_ratio": 0.8,
     "description": "One client setup failing to sign in from many addresses, nearly every time: a password spray over proxies."
    }
   ],
   "outcomes": {
    "sign_in_failed": "failure"
   }
  }
 ],
 [
  "woocommerce",
  "WooCommerce stores: everything in wordpress, and card testing.",
  {
   "version": "woocommerce-template-1",
   "description": "For a WooCommerce store: everything in the wordpress template, and card testing at each checkout. Starts in shadow mode. The paths and cookies are WordPress's own. If WordPress is in a folder such as /blog/, put the folder in front of each path. The WordPress plugin reports the outcomes this policy names. Then replay your logs with python -m oluso.replay and enforce one route at a time.",
   "mode": "shadow",
   "session_keys": [
    "wordpress_logged_in_*",
    "wp_woocommerce_session_*"
   ],
   "address_flag_verdict": "challenge",
   "routes": [
    {
     "name": "save-card",
     "path_prefix": "/my-account/add-payment-method/",
     "action": "save_card",
     "methods": [
      "POST"
     ],
     "description": "Where a shopper saves a card. Your processor checks each one, so card testers use it like a checkout."
    },
    {
     "name": "store-lost-password",
     "path_prefix": "/my-account/lost-password/",
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Where a shopper asks for a new password."
    },
    {
     "name": "store-account-pages",
     "path_prefix": "/my-account/{page}",
     "action": "default",
     "methods": [
      "POST"
     ],
     "description": "What a signed-in shopper changes, such as an address, and what plugins add, such as a form that takes a photo."
    },
    {
     "name": "store-account",
     "path_prefix": "/my-account/",
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Where shoppers sign in and register. Change it, and the routes under it, if your account page has another address."
    },
    {
     "name": "checkout-block",
     "path_prefix": "/wp-json/wc/store/v1/checkout",
     "action": "checkout",
     "description": "Where the checkout block submits a payment."
    },
    {
     "name": "checkout-block-old",
     "path_prefix": "/wp-json/wc/store/checkout",
     "action": "checkout",
     "description": "Where the checkout block submits a payment, without a version."
    },
    {
     "name": "cart-batch",
     "path_prefix": "/wp-json/wc/store/v1/batch",
     "action": "batch",
     "description": "The cart block's changes. One request can hold 25 calls, and each can be a payment."
    },
    {
     "name": "cart-batch-old",
     "path_prefix": "/wp-json/wc/store/batch",
     "action": "batch",
     "description": "The same, without a version. One request can hold 25 calls, and each can be a payment."
    },
    {
     "name": "rest-batch",
     "path_prefix": "/wp-json/batch/v1",
     "action": "batch",
     "description": "WordPress's own batches, which the editor sends. One request can hold 25 calls, and each can be a payment."
    },
    {
     "name": "checkout",
     "path_prefix": "/checkout/",
     "action": "checkout",
     "methods": [
      "POST"
     ],
     "description": "The checkout page without its script, and the page for paying an existing order. Change it if your checkout page has another address."
    },
    {
     "name": "checkout-block-index",
     "path_prefix": "/index.php/wp-json/wc/store/v1/checkout",
     "action": "checkout",
     "description": "checkout-block, on a site whose permalinks start with /index.php/."
    },
    {
     "name": "checkout-block-old-index",
     "path_prefix": "/index.php/wp-json/wc/store/checkout",
     "action": "checkout",
     "description": "checkout-block-old, on a site whose permalinks start with /index.php/."
    },
    {
     "name": "cart-batch-index",
     "path_prefix": "/index.php/wp-json/wc/store/v1/batch",
     "action": "batch",
     "description": "cart-batch, on a site whose permalinks start with /index.php/."
    },
    {
     "name": "cart-batch-old-index",
     "path_prefix": "/index.php/wp-json/wc/store/batch",
     "action": "batch",
     "description": "cart-batch-old, on a site whose permalinks start with /index.php/."
    },
    {
     "name": "rest-batch-index",
     "path_prefix": "/index.php/wp-json/batch/v1",
     "action": "batch",
     "description": "rest-batch, on a site whose permalinks start with /index.php/."
    },
    {
     "name": "sign-in",
     "path_prefix": "/wp-login.php",
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Sign-in, lost password, and registration, which all post here with a different ?action=."
    },
    {
     "name": "comment",
     "path_prefix": "/wp-comments-post.php",
     "action": "comment",
     "methods": [
      "POST"
     ],
     "description": "Where a comment is posted."
    },
    {
     "name": "sign-in-page",
     "path_prefix": "/wp-login.php",
     "action": "default",
     "description": "The sign-in page itself, and the links WordPress emails for a new password."
    },
    {
     "name": "admin-ajax",
     "path_prefix": "/wp-admin/admin-ajax.php",
     "action": "ajax",
     "description": "Calls that themes and plugins make from the pages readers open."
    },
    {
     "name": "save-post-classic",
     "path_prefix": "/wp-admin/post.php",
     "action": "edit",
     "methods": [
      "POST",
      "PUT",
      "PATCH"
     ],
     "cookies": [
      "wordpress_logged_in_*"
     ],
     "description": "Where the editor saves a post in the classic editor. Only for a request with the cookie of someone who is signed in, because an editor may write what counts as an attack from anyone else."
    },
    {
     "name": "admin",
     "path_prefix": "/wp-admin/",
     "action": "default",
     "description": "The dashboard."
    },
    {
     "name": "xmlrpc",
     "path_prefix": "/xmlrpc.php",
     "action": "xmlrpc",
     "description": "The old remote API. Most sites don't need it. If nothing you use calls it, turn it off in your web server."
    },
    {
     "name": "current-user",
     "path_prefix": "/wp-json/wp/v2/users/me",
     "action": "default",
     "description": "Who is signed in, which themes and the editor ask often."
    },
    {
     "name": "user-list",
     "path_prefix": "/wp-json/wp/v2/users",
     "action": "users",
     "description": "The REST API's list of authors, which gives away sign-in names."
    },
    {
     "name": "save-post",
     "path_prefix": "/wp-json/wp/v2/posts",
     "action": "edit",
     "methods": [
      "POST",
      "PUT",
      "PATCH"
     ],
     "cookies": [
      "wordpress_logged_in_*"
     ],
     "description": "Where the editor saves a post. Only for a request with the cookie of someone who is signed in, because an editor may write what counts as an attack from anyone else."
    },
    {
     "name": "save-page",
     "path_prefix": "/wp-json/wp/v2/pages",
     "action": "edit",
     "methods": [
      "POST",
      "PUT",
      "PATCH"
     ],
     "cookies": [
      "wordpress_logged_in_*"
     ],
     "description": "Where the editor saves a page. Only for a request with the cookie of someone who is signed in, because an editor may write what counts as an attack from anyone else."
    },
    {
     "name": "rest-api",
     "path_prefix": "/wp-json/",
     "action": "default",
     "description": "The REST API, which the block editor, embeds, and many plugins call."
    },
    {
     "name": "uploads",
     "path_prefix": "/wp-content/uploads/",
     "action": "default",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "Files readers open, such as PDFs. A POST here still counts as scanning, and so does any request for a server script, such as x.php or x.phtml/a.png. Turn PHP off for this folder in your web server."
    },
    {
     "name": "plugin-version",
     "path_prefix": "/{content}/plugins/{plugin}/readme.txt",
     "action": "default",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "A plugin's version notes, which readers never open and scanners read to find old versions. {content} stands for wp-content, so that the route doesn't make the path one of the site's own: it still counts as scanning."
    },
    {
     "name": "plugin-changes",
     "path_prefix": "/{content}/plugins/{plugin}/changelog.txt",
     "action": "default",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "A plugin's version notes, which readers never open and scanners read to find old versions. {content} stands for wp-content, so that the route doesn't make the path one of the site's own: it still counts as scanning."
    },
    {
     "name": "theme-version",
     "path_prefix": "/{content}/themes/{theme}/readme.txt",
     "action": "default",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "A theme's version notes, which readers never open and scanners read to find old versions. {content} stands for wp-content, so that the route doesn't make the path one of the site's own: it still counts as scanning."
    },
    {
     "name": "plugin-scripts",
     "path_prefix": "/wp-content/plugins/{plugin}/{file}.php",
     "action": "site_scripts",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "A plugin's PHP files. A page may load a few, and scanners ask for them to find a plugin with a known hole. If a program of yours calls one, such as a scheduled job, add a route for the file before this one."
    },
    {
     "name": "plugin-scripts-2",
     "path_prefix": "/wp-content/plugins/{plugin}/{folder_1}/{file}.php",
     "action": "site_scripts",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "The same, for a file 2 levels down."
    },
    {
     "name": "plugin-scripts-3",
     "path_prefix": "/wp-content/plugins/{plugin}/{folder_1}/{folder_2}/{file}.php",
     "action": "site_scripts",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "The same, for a file 3 levels down."
    },
    {
     "name": "plugin-scripts-4",
     "path_prefix": "/wp-content/plugins/{plugin}/{folder_1}/{folder_2}/{folder_3}/{file}.php",
     "action": "site_scripts",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "The same, for a file 4 levels down."
    },
    {
     "name": "plugin-scripts-5",
     "path_prefix": "/wp-content/plugins/{plugin}/{folder_1}/{folder_2}/{folder_3}/{folder_4}/{file}.php",
     "action": "site_scripts",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "The same, for a file 5 levels down."
    },
    {
     "name": "theme-scripts",
     "path_prefix": "/wp-content/themes/{theme}/{file}.php",
     "action": "site_scripts",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "A theme's PHP files. A page may load a few, and scanners ask for them to find a theme with a known hole. If a program of yours calls one, such as a scheduled job, add a route for the file before this one."
    },
    {
     "name": "theme-scripts-2",
     "path_prefix": "/wp-content/themes/{theme}/{folder_1}/{file}.php",
     "action": "site_scripts",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "The same, for a file 2 levels down."
    },
    {
     "name": "theme-scripts-3",
     "path_prefix": "/wp-content/themes/{theme}/{folder_1}/{folder_2}/{file}.php",
     "action": "site_scripts",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "The same, for a file 3 levels down."
    },
    {
     "name": "theme-scripts-4",
     "path_prefix": "/wp-content/themes/{theme}/{folder_1}/{folder_2}/{folder_3}/{file}.php",
     "action": "site_scripts",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "The same, for a file 4 levels down."
    },
    {
     "name": "theme-scripts-5",
     "path_prefix": "/wp-content/themes/{theme}/{folder_1}/{folder_2}/{folder_3}/{folder_4}/{file}.php",
     "action": "site_scripts",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "The same, for a file 5 levels down."
    },
    {
     "name": "core-php",
     "path_prefix": "/wp-includes/js/{file}.php",
     "action": "site_scripts",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "PHP files among WordPress's own scripts. An editor's page loads one."
    },
    {
     "name": "core-php-2",
     "path_prefix": "/wp-includes/js/{folder_1}/{file}.php",
     "action": "site_scripts",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "The same, for a file 2 levels down."
    },
    {
     "name": "plugin-files",
     "path_prefix": "/wp-content/plugins/",
     "action": "site_files",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "Files that a plugin's pages load in the reader's browser, such as a PDF viewer, a search script, or an animation. A POST here still counts as scanning. If a plugin's pages post to a file of its own, add a route for the file."
    },
    {
     "name": "theme-files",
     "path_prefix": "/wp-content/themes/",
     "action": "site_files",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "Files that a theme's pages load in the reader's browser, such as a PDF viewer, a search script, or an animation. A POST here still counts as scanning. If a plugin's pages post to a file of its own, add a route for the file."
    },
    {
     "name": "core-scripts",
     "path_prefix": "/wp-includes/js/",
     "action": "site_files",
     "methods": [
      "GET",
      "HEAD"
     ],
     "description": "Files that WordPress's own scripts load. The rest of /wp-includes/ still counts as scanning, except page assets."
    },
    {
     "name": "current-user-index",
     "path_prefix": "/index.php/wp-json/wp/v2/users/me",
     "action": "default",
     "description": "current-user, on a site whose permalinks start with /index.php/."
    },
    {
     "name": "user-list-index",
     "path_prefix": "/index.php/wp-json/wp/v2/users",
     "action": "users",
     "description": "user-list, on a site whose permalinks start with /index.php/."
    },
    {
     "name": "save-post-index",
     "path_prefix": "/index.php/wp-json/wp/v2/posts",
     "action": "edit",
     "methods": [
      "POST",
      "PUT",
      "PATCH"
     ],
     "cookies": [
      "wordpress_logged_in_*"
     ],
     "description": "save-post, on a site whose permalinks start with /index.php/."
    },
    {
     "name": "save-page-index",
     "path_prefix": "/index.php/wp-json/wp/v2/pages",
     "action": "edit",
     "methods": [
      "POST",
      "PUT",
      "PATCH"
     ],
     "cookies": [
      "wordpress_logged_in_*"
     ],
     "description": "save-page, on a site whose permalinks start with /index.php/."
    },
    {
     "name": "rest-api-index",
     "path_prefix": "/index.php/wp-json/",
     "action": "default",
     "description": "rest-api, on a site whose permalinks start with /index.php/."
    },
    {
     "name": "decoy",
     "path_prefix": "/admin-backup/",
     "decoy": true,
     "description": "A path no real user visits. Link it from nowhere; anyone who asks for it is scanning."
    },
    {
     "name": "rest-sign-in-guess",
     "path_prefix": "/wp-json/",
     "action": "login",
     "methods": [
      "POST"
     ],
     "path_ends": [
      "login",
      "log-in",
      "log_in",
      "logon",
      "signin",
      "sign-in",
      "sign_in",
      "login_check",
      "wp-login.php",
      "callback/credentials"
     ],
     "description": "Sign-ins that a plugin or theme adds to the REST API, known by how their path ends."
    },
    {
     "name": "rest-session-guess",
     "path_prefix": "/wp-json/",
     "action": "login",
     "methods": [
      "POST"
     ],
     "path_ends": [
      "token",
      "auth",
      "authenticate",
      "session",
      "sessions"
     ],
     "fields": [
      "password",
      "passwd",
      "pwd",
      "pass"
     ],
     "description": "The same, at a path that ends in a word with other uses too, such as /wp-json/jwt-auth/v1/token. Only a request that carries a password counts."
    },
    {
     "name": "rest-sign-in-guess-index",
     "path_prefix": "/index.php/wp-json/",
     "action": "login",
     "methods": [
      "POST"
     ],
     "path_ends": [
      "login",
      "log-in",
      "log_in",
      "logon",
      "signin",
      "sign-in",
      "sign_in",
      "login_check",
      "wp-login.php",
      "callback/credentials"
     ],
     "description": "rest-sign-in-guess, on a site whose permalinks start with /index.php/."
    },
    {
     "name": "rest-session-guess-index",
     "path_prefix": "/index.php/wp-json/",
     "action": "login",
     "methods": [
      "POST"
     ],
     "path_ends": [
      "token",
      "auth",
      "authenticate",
      "session",
      "sessions"
     ],
     "fields": [
      "password",
      "passwd",
      "pwd",
      "pass"
     ],
     "description": "rest-session-guess, on a site whose permalinks start with /index.php/."
    },
    {
     "name": "sign-in-guess",
     "path_prefix": "/",
     "path_ends": [
      "login",
      "log-in",
      "log_in",
      "logon",
      "signin",
      "sign-in",
      "sign_in",
      "login_check",
      "wp-login.php",
      "callback/credentials"
     ],
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Sign-in forms Oluso knows by how their path ends, in any folder, with or without an extension such as .php. Once sign-in has your path, delete this route, or keep only the endings your app uses."
    },
    {
     "name": "session-guess",
     "path_prefix": "/",
     "path_ends": [
      "/auth",
      "api/auth",
      "/session",
      "api/session",
      "/sessions",
      "api/sessions",
      "auth/sessions",
      "/token",
      "api/token",
      "auth/token",
      "oauth/token",
      "oauth2/token",
      "connect/token",
      "openid-connect/token",
      "administrator/index.php",
      "/authenticate",
      "api/authenticate",
      "auth/authenticate",
      "user/authenticate",
      "users/authenticate",
      "auth/local",
      "login/*",
      "log-in/*",
      "log_in/*",
      "logon/*",
      "signin/*",
      "sign-in/*",
      "sign_in/*"
     ],
     "fields": [
      "password",
      "passwd",
      "pwd",
      "pass"
     ],
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Sign-ins at paths that end in a word with other uses too, in any folder, or that go on after a word for signing in. Only a request that carries a password counts, so restoring a session or refreshing a token doesn't."
    },
    {
     "name": "unread-sign-in-guess",
     "path_prefix": "/",
     "path_ends": [
      "/authenticate",
      "api/authenticate",
      "auth/authenticate",
      "user/authenticate",
      "users/authenticate",
      "auth/local",
      "login/*",
      "log-in/*",
      "log_in/*",
      "logon/*",
      "signin/*",
      "sign-in/*",
      "sign_in/*"
     ],
     "unread": true,
     "action": "login",
     "methods": [
      "POST"
     ],
     "description": "Posts in any folder to the paths of session-guess that mean signing in and little else, with a body Oluso can't read. It could hold a password, so it counts as a sign-in. Delete this route when you delete session-guess."
    },
    {
     "name": "unread-guess",
     "path_prefix": "/",
     "path_ends": [
      "/auth",
      "api/auth",
      "/session",
      "api/session",
      "/sessions",
      "api/sessions",
      "auth/sessions",
      "/token",
      "api/token",
      "auth/token",
      "oauth/token",
      "oauth2/token",
      "connect/token",
      "openid-connect/token",
      "administrator/index.php"
     ],
     "unread": true,
     "action": "unread_session",
     "methods": [
      "POST"
     ],
     "description": "Posts to the other paths of session-guess with a body Oluso can't read, so it can't tell whether there's a password in it. Delete this route when you delete session-guess."
    }
   ],
   "actions": {
    "default": {
     "description": "Every route no other action covers.",
     "challenge_at": 60,
     "block_at": 100,
     "limits": [
      {
       "name": "not-found-surge",
       "by": "all",
       "max": 60,
       "window": 600,
       "outcome": "not_found",
       "verdict": "challenge",
       "min_failure_ratio": 0.5,
       "description": "The whole site answering not found far more than usual."
      }
     ]
    },
    "checkout": {
     "description": "Payments. The WordPress plugin reports card_declined when the shopper's own request fails to pay. The limits on declines are in global_limits.",
     "limits": [
      {
       "name": "checkout-decline-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "card_declined",
       "verdict": "challenge",
       "min_failure_ratio": 0.5,
       "description": "Payments declined far more than usual across the whole checkout."
      }
     ]
    },
    "batch": {
     "description": "Many REST calls in one request. The plugin reports one declined card for all of them, and the cart block and the editor never pay in a batch, so these limits stop a card tester sooner than the ones in global_limits.",
     "limits": [
      {
       "name": "batch-ip-declines",
       "by": "ip",
       "max": 1,
       "window": 3600,
       "outcome": "card_declined",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "passable": true,
       "description": "A batch with a declined card from one address. Passable, because many shoppers can share an address."
      },
      {
       "name": "batch-ip-declines-many",
       "by": "ip",
       "max": 4,
       "window": 3600,
       "outcome": "card_declined",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "description": "Batch after batch with a declined card from one address: as many as 100 cards."
      },
      {
       "name": "batch-session-declines",
       "by": "session",
       "max": 3,
       "window": 3600,
       "outcome": "card_declined",
       "verdict": "block",
       "flag_ttl": 3600,
       "description": "Batches with a declined card in one session."
      }
     ]
    },
    "save_card": {
     "description": "Saving a card to an account. Nothing reports a declined one, so every try counts. The WordPress plugin names this action wherever the form posts.",
     "limits": [
      {
       "name": "save-card-session",
       "by": "session",
       "max": 5,
       "window": 3600,
       "verdict": "challenge",
       "description": "Cards saved in one session in an hour."
      },
      {
       "name": "save-card-ip",
       "by": "ip",
       "max": 15,
       "window": 3600,
       "verdict": "challenge",
       "passable": true,
       "description": "Cards saved from one address in an hour. Passable, because many people can share an address."
      }
     ]
    },
    "login": {
     "description": "Sign-in, lost password, and registration. WordPress shows the form again with a 200 when a sign-in fails, so report failure with the outcome, as the WordPress plugin does. Outside the plugin, set TARGET_FIELDS to log, user_login, username, and email.",
     "challenge_at": 50,
     "block_at": 90,
     "weights": {
      "unread_input": 50
     },
     "limits": [
      {
       "name": "login-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 900,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "Failed sign-ins from one address."
      },
      {
       "name": "login-ip-burst",
       "by": "ip",
       "max": 30,
       "window": 300,
       "verdict": "challenge",
       "flag_ttl": 3600,
       "passable": true,
       "description": "Sign-in attempts from one address, failed or not."
      },
      {
       "name": "login-ip-pace",
       "by": "ip",
       "max": 5,
       "window": 10,
       "verdict": "challenge",
       "passable": true,
       "people_only": true,
       "description": "Requests to sign in from one address within ten seconds: a script, or many people at once. Every POST under the sign-in path counts, so raise max if a sign-in takes several. Passable, and it sets no flag, because an office can trip it."
      },
      {
       "name": "login-session-pace",
       "by": "session",
       "max": 4,
       "window": 10,
       "verdict": "challenge",
       "flag_ttl": 600,
       "passable": true,
       "people_only": true,
       "description": "Requests to sign in from one session within ten seconds, faster than a person retypes a password. Every POST under the sign-in path counts, so raise max if a sign-in takes several."
      },
      {
       "name": "login-accounts-per-ip",
       "by": "ip",
       "max": 10,
       "window": 3600,
       "distinct": "target",
       "outcome": "failure",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "min_failure_ratio": 0.8,
       "description": "One address failing on many different accounts, nearly every account it tries: credential stuffing."
      },
      {
       "name": "login-client-spread",
       "by": "fingerprint_ips",
       "max": 10,
       "window": 3600,
       "outcome": "failure",
       "verdict": "block",
       "flag_ttl": 3600,
       "min_failure_ratio": 0.8,
       "description": "One client setup failing from many addresses, nearly every time: a password spray over proxies."
      },
      {
       "name": "login-account-spread",
       "by": "target_ips",
       "max": 5,
       "window": 3600,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "One account failing from many addresses."
      },
      {
       "name": "login-account-day",
       "by": "target",
       "max": 20,
       "window": 86400,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "One account failing all day."
      },
      {
       "name": "login-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.7,
       "description": "The whole sign-in form failing far more than usual."
      },
      {
       "name": "login-names-per-ip",
       "by": "ip",
       "max": 60,
       "window": 3600,
       "distinct": "target",
       "verdict": "challenge",
       "passable": true,
       "description": "One address naming many accounts, whatever the answer: reset emails sent to a list of names, sign-ups in bulk, or stuffing that nothing reports as failed. Passable, because an office shares an address."
      },
      {
       "name": "login-account-hour",
       "by": "target",
       "max": 15,
       "window": 3600,
       "verdict": "challenge",
       "passable": true,
       "description": "Sign-ins and reset emails for one account in an hour: someone flooding one person's inbox. Passable, so the owner still gets in."
      }
     ],
     "forbidden_fields": [
      "wp_capabilities",
      "wp_user_level"
     ]
    },
    "comment": {
     "description": "Posting a comment.",
     "limits": [
      {
       "name": "comment-session",
       "by": "session",
       "max": 5,
       "window": 600,
       "verdict": "challenge",
       "description": "Comments from one session in ten minutes."
      },
      {
       "name": "comment-ip",
       "by": "ip",
       "max": 10,
       "window": 600,
       "verdict": "challenge",
       "passable": true,
       "description": "Comments from one address in ten minutes."
      }
     ]
    },
    "ajax": {
     "description": "Calls from themes and plugins. A page can make many, so there's no limit of its own. A page builder saves a whole page in one call, with more fields than Oluso reads, so that counts for little here.",
     "weights": {
      "unread_input": 5
     },
     "limits": []
    },
    "edit": {
     "description": "Saving a post or page, for a request that names the cookie of someone who is signed in. A post about SQL holds SQL, and a page with an embed holds a script, so those count for little here. Nothing says that the cookie is real, so a link to a local address still blocks the save; see edit_verified. A route with this action needs cookies, as save-post has. For a custom post type, copy that route.",
     "weights": {
      "sql_injection": 20,
      "command_injection": 20,
      "injection_probe": 10,
      "sql_probe": 0,
      "internal_url_mention": 0
     },
     "limits": [
      {
       "name": "edit-ip-refused",
       "by": "ip",
       "max": 20,
       "window": 600,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "Saves from one address that WordPress refuses: someone with a made-up cookie. An editor who is signed out while a page is open sends one a minute."
      }
     ]
    },
    "edit_verified": {
     "description": "Saving what an editor writes, once WordPress says that the sign-in is real and that the person can write posts. The WordPress plugin asks, and names this action for posts, pages, patterns, templates, products, and the classic editor's autosaves. A guide to a router may link to 192.168.1.1 here. Don't give this action to a route, because a route can't tell a real sign-in from a made-up one.",
     "weights": {
      "sql_injection": 20,
      "command_injection": 20,
      "injection_probe": 10,
      "sql_probe": 0,
      "internal_url_mention": 0,
      "single_label_url": 0,
      "ip_literal_url": 0,
      "open_redirector": 0,
      "unread_input": 5
     },
     "disabled": [
      "internal_url",
      "script_injection"
     ],
     "limits": []
    },
    "site_files": {
     "description": "Files of plugins, themes, and WordPress itself that aren't PHP, and PHP files deeper than the routes for them reach.",
     "limits": [
      {
       "name": "site-files-missing",
       "by": "ip",
       "max": 10,
       "window": 3600,
       "distinct": "path",
       "outcome": "not_found",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "min_failure_ratio": 0.8,
       "passable": true,
       "description": "Different files that don't exist, asked for from one address, and hardly any that do: someone guessing which plugins the site has. Passable, because a page can point at missing files too."
      }
     ]
    },
    "site_scripts": {
     "description": "PHP files of plugins, themes, and WordPress itself. A reader's browser may load a few. One oddity is enough for a challenge here, such as a script's user agent or a missing header. A stray quote in a search, a double slash in a theme's link, and Tor each count for less than that.",
     "challenge_at": 25,
     "weights": {
      "sql_probe": 20,
      "path_variant": 20,
      "tor": 20
     },
     "limits": [
      {
       "name": "site-scripts-missing",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "distinct": "path",
       "outcome": "not_found",
       "verdict": "challenge",
       "flag_ttl": 3600,
       "passable": true,
       "description": "Different PHP files that don't exist, asked for from one address: someone guessing which plugins the site has. Passable, because an office shares an address."
      },
      {
       "name": "site-scripts-walked",
       "by": "ip",
       "max": 10,
       "window": 3600,
       "distinct": "path",
       "verdict": "challenge",
       "passable": true,
       "description": "Different PHP files asked for from one address, whatever the site answered. Every reader loads the same few, so a shared address doesn't add up. Passable, in case your pages load more."
      }
     ]
    },
    "page_password": {
     "description": "Opening a page that has a password, which posts to /wp-login.php?action=postpass. Its visitors share one password and have no account, so a class can open it together. The path can't tell it from a sign-in, so the WordPress plugin names this action.",
     "limits": [
      {
       "name": "page-password-ip",
       "by": "ip",
       "max": 60,
       "window": 300,
       "verdict": "challenge",
       "passable": true,
       "description": "Tries from one address in five minutes. Passable, and it sets no flag, because a school shares an address."
      }
     ]
    },
    "mixed_form": {
     "description": "A request that is two things at once: a WooCommerce sign-in, reset, or registration form together with a saved card, a comment, or a REST call, or a REST call named with ?rest_route= at the address of another page. WordPress may act on both, and each has limits that the other's action lacks. No page sends one, so it's refused. The WordPress plugin names this action.",
     "challenge_at": 0,
     "block_at": 0,
     "limits": []
    },
    "xmlrpc": {
     "description": "XML-RPC, which attackers use to guess passwords and to send pingbacks at other sites. Its callers are programs, and no program solves a challenge, so each limit stops them.",
     "limits": [
      {
       "name": "xmlrpc-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 3600,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "Failed sign-ins over XML-RPC from one address."
      },
      {
       "name": "xmlrpc-ip-rate",
       "by": "ip",
       "max": 60,
       "window": 300,
       "verdict": "challenge",
       "description": "Calls from one address in five minutes."
      },
      {
       "name": "xmlrpc-failure-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.7,
       "description": "XML-RPC sign-ins failing far more than usual, from many addresses."
      },
      {
       "name": "xmlrpc-surge",
       "by": "all",
       "max": 300,
       "window": 600,
       "verdict": "challenge",
       "surge_factor": 5,
       "baseline_windows": 144,
       "description": "Calls far above the usual rate: a pingback flood that uses your site against another."
      }
     ]
    },
    "users": {
     "description": "Reading author records. The editor reads a few, and a script that collects sign-in names walks their numbers or the list's pages. A single page of the list looks like anyone's, so to hide it, turn it off in WordPress for visitors who aren't signed in.",
     "limits": [
      {
       "name": "users-refused",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "distinct": "path",
       "outcome": "failure",
       "verdict": "challenge",
       "description": "Different author records one address may not read."
      },
      {
       "name": "users-missing",
       "by": "ip",
       "max": 5,
       "window": 3600,
       "distinct": "path",
       "outcome": "not_found",
       "verdict": "challenge",
       "description": "Different author records that don't exist, asked for from one address."
      },
      {
       "name": "users-read",
       "by": "ip",
       "max": 30,
       "window": 600,
       "distinct": "path",
       "verdict": "challenge",
       "passable": true,
       "description": "Different author records read from one address in ten minutes. Passable, because a newsroom shares an address."
      },
      {
       "name": "users-rate",
       "by": "ip",
       "max": 100,
       "window": 600,
       "verdict": "challenge",
       "passable": true,
       "description": "Requests for authors from one address in ten minutes, whatever they name. A script that walks the list with ?page= or ?include= stays on one path."
      }
     ]
    },
    "unread_session": {
     "description": "Posts to a session or token path with a body Oluso can't read, so a password in it can't be seen.",
     "limits": [
      {
       "name": "unread-session-ip-failures",
       "by": "ip",
       "max": 10,
       "window": 900,
       "outcome": "failure",
       "verdict": "challenge",
       "description": "Posts refused at session and token paths, from one address, with a body Oluso can't read: someone guessing passwords and hiding them."
      },
      {
       "name": "unread-session-ip-rate",
       "by": "ip",
       "max": 600,
       "window": 900,
       "verdict": "challenge",
       "description": "Posts to session and token paths from one address with a body Oluso can't read, refused or not. Raise max if many people behind one address save big sessions."
      },
      {
       "name": "unread-session-client-spread",
       "by": "fingerprint",
       "max": 10,
       "window": 900,
       "distinct": "ip",
       "min_distinct": 10,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.8,
       "description": "One client setup refused at session and token paths from many addresses, nearly every time, with bodies Oluso can't read: a password spray over proxies."
      },
      {
       "name": "unread-session-surge",
       "by": "all",
       "max": 30,
       "window": 600,
       "outcome": "failure",
       "verdict": "challenge",
       "min_failure_ratio": 0.7,
       "description": "Posts with a body Oluso can't read, refused at session and token paths far more than usual, from any address."
      }
     ]
    }
   },
   "global_limits": [
    {
     "name": "not-found-spray",
     "by": "ip",
     "max": 20,
     "window": 600,
     "outcome": "not_found",
     "verdict": "challenge",
     "flag_ttl": 3600,
     "description": "One address asking for many pages that don't exist: a scanner."
    },
    {
     "name": "client-not-found-spread",
     "by": "fingerprint_ips",
     "max": 30,
     "window": 3600,
     "outcome": "not_found",
     "verdict": "challenge",
     "min_failure_ratio": 0.3,
     "description": "One client setup missing pages from many addresses, nearly every time: a scanner on rotating proxies."
    },
    {
     "name": "ip-rate",
     "by": "ip",
     "max": 120,
     "window": 60,
     "verdict": "challenge",
     "passable": true,
     "assets_as_one": 5,
     "description": "Requests per minute from one address, with five images, scripts, or other page assets counting as one. Passable, because a carrier or office address carries many people."
    },
    {
     "name": "many-tools",
     "by": "ip",
     "max": 4,
     "window": 3600,
     "distinct": "fingerprint",
     "outcome": "not_found",
     "verdict": "challenge",
     "flag_ttl": 86400,
     "description": "Several different clients missing pages from one address: one machine running several tools."
    },
    {
     "name": "server-error-spray",
     "by": "ip",
     "max": 10,
     "window": 600,
     "outcome": "error",
     "verdict": "challenge",
     "min_failure_ratio": 0.5,
     "description": "One address causing server errors over and over: someone probing for a weak spot."
    },
    {
     "name": "session-clone",
     "by": "session_clients",
     "max": 2,
     "window": 3600,
     "verdict": "challenge",
     "passable": true,
     "description": "A signed-in session used by three different programs, such as a cookie copied from a browser into scripts. The second is WordPress itself: Site Health and the file editor call the site with the signed-in person's cookies. Passable, because a designer who previews phones in a browser's developer tools changes programs too. A script can't open the puzzle."
    },
    {
     "name": "declines-session",
     "by": "session",
     "max": 3,
     "window": 3600,
     "outcome": "card_declined",
     "verdict": "challenge",
     "passable": true,
     "description": "Declined cards in one session. Passable, because a shopper's own card can fail a few times."
    },
    {
     "name": "declines-session-many",
     "by": "session",
     "max": 8,
     "window": 3600,
     "outcome": "card_declined",
     "verdict": "block",
     "flag_ttl": 3600,
     "description": "Declined cards in one session, past what a shopper tries: card testing."
    },
    {
     "name": "declines-ip",
     "by": "ip",
     "max": 5,
     "window": 3600,
     "outcome": "card_declined",
     "verdict": "challenge",
     "passable": true,
     "description": "Declined cards from one address. Passable, because many shoppers can share an address."
    },
    {
     "name": "declines-ip-many",
     "by": "ip",
     "max": 20,
     "window": 3600,
     "outcome": "card_declined",
     "verdict": "challenge",
     "flag_ttl": 3600,
     "description": "Declined cards from one address, past what a shared one sees."
    },
    {
     "name": "declines-card",
     "by": "card",
     "max": 3,
     "window": 86400,
     "outcome": "card_declined",
     "verdict": "block",
     "flag_ttl": 86400,
     "description": "One card declined again and again: someone guessing its expiry date or security code."
    },
    {
     "name": "session-clone-many",
     "by": "session_clients",
     "max": 12,
     "window": 3600,
     "verdict": "block",
     "description": "A signed-in session used by more programs than a browser's developer tools offer devices: a copied cookie sent from many tools, or from one that keeps changing its name. A solved puzzle doesn't lift this. It lifts by itself once the past hour holds 12 or fewer."
    },
    {
     "name": "sign-in-failures-ip",
     "by": "ip",
     "max": 10,
     "window": 900,
     "outcome": "sign_in_failed",
     "verdict": "challenge",
     "passable": true,
     "description": "Failed sign-ins from one address where no route expects one, such as admin-ajax.php. Passable, because an office can share the address."
    },
    {
     "name": "sign-in-failures-ip-many",
     "by": "ip",
     "max": 30,
     "window": 3600,
     "outcome": "sign_in_failed",
     "verdict": "challenge",
     "flag_ttl": 3600,
     "min_failure_ratio": 0.5,
     "description": "The same, past what a shared address sees, when little else comes from it."
    },
    {
     "name": "sign-in-failures-spread",
     "by": "fingerprint_ips",
     "max": 10,
     "window": 3600,
     "outcome": "sign_in_failed",
     "verdict": "challenge",
     "flag_ttl": 3600,
     "min_failure_ratio": 0.8,
     "description": "One client setup failing to sign in from many addresses, nearly every time: a password spray over proxies."
    }
   ],
   "keys": {
    "card": {
     "description": "The card fingerprint your payment processor returns."
    }
   },
   "outcomes": {
    "card_declined": "failure",
    "sign_in_failed": "failure"
   }
  }
 ]
];
export const NEW_PACK = {
 "name": "my-business",
 "version": "1",
 "description": "This business's own rules, over the ones that ship with Oluso.",
 "extends": "oluso:community",
 "upstream": {
  "pack": "oluso-community",
  "version": "2026.12.21.1",
  "reviewed": {
   "oluso/write-disguised-as-read": {
    "fingerprint": "0cf8694ecbb5371a",
    "weight": 60,
    "mode": "active",
    "replaces": [],
    "origin": null
   },
   "oluso/debugger-session": {
    "fingerprint": "0b591a4460a189e4",
    "weight": 60,
    "mode": "active",
    "replaces": [],
    "origin": null
   },
   "oluso/byte-range-flood": {
    "fingerprint": "c54e52c2f53c0582",
    "weight": 60,
    "mode": "active",
    "replaces": [],
    "origin": null
   }
  }
 },
 "overrides": {},
 "rules": []
};
