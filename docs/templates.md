# Starter policies

Oluso ships a starter policy for each common kind of business. Each one is an ordinary policy file with a sentence
on every route, action, and limit saying what it's for.

```sh
python -m oluso init --list
python -m oluso init --template store --out policy.json
python -m oluso check --policy policy.json
```

Every template starts in shadow mode, so Oluso decides and logs but stops nothing. To put one to work:

1. Change each route's `path_prefix` to your own paths, and delete the routes you don't have.
2. Set `session_keys` to the cookie your framework keeps sessions in: `sessionid` for Django, `connect.sid` for
   Express, `laravel_session` for Laravel, `_session_id` for Rails, `PHPSESSID` for PHP.
3. Report the outcomes the template names, and give the adapter the keys it counts. The tables below list them.
4. Replay your access logs with `python -m oluso.replay` and read what it would have stopped. Tune the numbers that
   catch your own customers.
5. Set `"mode": "enforce"` on one route at a time.

The numbers come from how each kind of abuse is described in public, and not from your traffic. A busy store
needs higher page counts than a small one, and an API whose customers run many servers needs a higher network
count. Replay first.

Every template also has the parts every site needs: limits on not-found sprays, server-error sprays, and request
rates per address, a check for one session used by two programs, and a decoy path that no real user asks for.

The sign-in, password reset, and sign-up actions weight `unread_input` at 90, so a request whose body Oluso can't read
whole is blocked there. That stops an attacker from padding a sign-in past the size limit to hide what's in it. If one
of these forms takes a file, such as a profile photo, raise `MAX_BODY` above your largest upload, or lower that weight
in the action. The PHP and WordPress clients send a form without its files, so an upload there always counts as
unread.

## Templates

| Template | For | What it adds |
|---|---|---|
| `basic` | Any small site | Sign-in, password reset, sign-up, and a contact form. |
| `store` | Online stores | Card testing at checkout, coupon and gift card guessing, held stock, catalog scraping, search, review farms, and text message codes. |
| `saas` | Software sold online | Free trial farming, API key sharing and guessing, bulk exports, invite spam, webhooks aimed inside your network, and card testing on the billing page. |
| `marketplace` | Marketplaces | Fake listings, message spam, review farms, listing scrapers, card testing, and seller payouts. |
| `wallet` | Businesses that hold balances | Account takeover, double-spend races, payout account changes, record scraping, and callbacks from payment and messaging providers. Pair it with [money rules](money.md). |
| `bookings` | Tickets, tables, rooms, appointments | Seats and slots held and never booked, availability scraping, card testing, and voucher guessing. |
| `content` | Publishers and communities | Article scraping, comment spam, and newsletter sign-up abuse. |

## What your app reports

A template counts outcomes that a status code can't show, so your app reports them: with the `X-Oluso-Outcome`
response header, or with the outcome attribute of your [adapter](adapters.md#telling-oluso-how-a-request-went).

| Outcome | Report it when | Templates |
|---|---|---|
| `card_declined` | The payment processor declines a card. Add the card's fingerprint as the `card` key. | store, saas, marketplace, bookings |
| `purchased` | An order is paid. It confirms a held item. | store |
| `booked` | A booking is paid. It confirms a held seat or slot. | bookings |
| `invalid_code` | A coupon, voucher, or gift card code doesn't exist. | store, bookings |
| `code_verified` | A one-time code is entered correctly. | store, saas, marketplace, wallet, bookings |
| `wrong_code` | A one-time code is entered wrong. | store, saas, marketplace, wallet, bookings |
| `email_verified` | Someone opens the link in their verification email. | saas |

## Keys your app names

| Key | What it is | Where it usually comes from |
|---|---|---|
| `card` | The card fingerprint your payment processor returns. | Your view, after it asks the processor, through the adapter's keys attribute or `oluso_check`. |
| `code` | The coupon, voucher, or gift card code. | A body field: `"KEY_FIELDS": {"code": ["coupon", "code"]}`. |
| `phone` | The number a one-time code is sent to, in international format. Only its digits count. | A body field: `"KEY_FIELDS": {"phone": ["phone", "phone_number"]}`. Name every field your app reads a number from. |
| `phone_prefix` | The first four digits of `phone`. Oluso works it out. | Nothing to do. |
| `api_key` | The key an API call carries. | A header: `"KEY_HEADERS": {"api_key": "X-API-Key"}`. |
| `recipient` | The user a message goes to. | A body field: `"KEY_FIELDS": {"recipient": ["to", "recipient_id"]}`. |

## Text message codes

Every template with sign-in codes counts codes sent and codes entered, by address, by number, and by number range.
A range whose texts are almost never entered gets a challenge. That is SMS pumping: someone requests texts to
numbers whose operator pays them for each text you send. The challenge is passable, so a person in the range
solves it and gets their code, and pumping can't shut the range for everyone in it.

The strongest defense is a list of the places you serve. Add it to `send_code`:

```json
"key_values": {"phone_prefix": ["44", "33", "1"]}
```

Each entry is a start, so `44` covers every UK number and `33` every French one. `1` covers the United States and
Canada, and also the Caribbean countries that share the +1 code, which are common SMS pumping destinations. If you
serve only some of them, list area codes instead, such as `1212` or `1416`. A request to send a code anywhere else
is blocked.
