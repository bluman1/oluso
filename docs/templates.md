# Starter policies

Oluso ships a starter policy for each common kind of business. Each one is an ordinary policy file with a sentence
on every route, action, and limit saying what it's for. `init` with no `--template` builds a policy from the same
parts, for the routes it finds in the app's source; see step 3 of the [README](../README.md#3-write-the-policy).

```sh
python -m oluso init --list
python -m oluso init --template store --out policy.json
python -m oluso check --policy policy.json
```

Every template starts in shadow mode, so Oluso decides and logs but stops nothing. To put one to work:

1. Change each route's `path_prefix` to your own paths, and delete the routes you don't have. The `wordpress` and
   `woocommerce` templates already have [WordPress's paths](#wordpress). The routes whose names end in `-guess` look
   for sign-in forms; see [Sign-in forms nobody named](#sign-in-forms-nobody-named).
2. Set `session_keys` to the cookie your framework keeps sessions in: `sessionid` for Django, `connect.sid` for
   Express, `laravel_session` for Laravel, `_session_id` for Rails, `PHPSESSID` for PHP. The two WordPress templates
   already name theirs.
3. If your site has scripts in `/cgi-bin/` that programs call, such as a data service people reach with `curl` or
   Python, add a route for the folder: `{"name": "scripts", "path_prefix": "/cgi-bin/", "action": "default"}`. Without
   it, those programs get a challenge they can't solve. The route also stops Oluso from flagging the scripts there that
   attackers look for, such as `/cgi-bin/php-cgi`. When programs call only one script, name that one instead, as in
   `/cgi-bin/data.pl`. Visitors with a browser need no route.
4. Report the outcomes the template names, and give the adapter the keys it counts. The tables below list them.
5. Replay your access logs with `python -m oluso.replay` and read what it would have stopped. Tune the numbers that
   catch your own customers.
6. Set `"mode": "enforce"` on one route at a time.

The numbers come from how each kind of abuse is described in public, and not from your traffic. A busy store
needs higher page counts than a small one, and an API whose customers run many servers needs a higher network
count. Replay first.

Every template also has the parts every site needs: limits on not-found sprays, server-error sprays, and request
rates per address, a check for one session used by two programs, and a decoy path that no real user asks for.

The request rate, `ip-rate`, is 120 a minute for each address, with five images, scripts, or other [page
assets](how-it-works.md#page-assets) counting as one request. In a minute, one address can make:

| What it asks for | Before the challenge |
|---|---|
| Pages and API calls only | 120 |
| Page assets only | 600 |
| Pages that load 40 assets each | 13 pages with their assets |

A browser that loads 130 images a minute, as one on a photo-heavy news site can, counts as 26 requests, so four of them
fit behind one address with room for 16 pages. The challenge is passable. If your pages load more than that, such as a
map that draws hundreds of tiles, or your customers share addresses, raise `max` or `assets_as_one`. A policy written
before this setting existed counts every asset as a request until you add `"assets_as_one": 5` to its `ip-rate`.

A page asset is known by its path alone. If a route takes free text in its path, such as `/search/<term>` or
`/users/<name>`, a sender can ask for `/search/x.png` and get 600 of those pages a minute. Name each such route in the
policy, and give its action a limit of its own, as the search, browsing, and record actions have.

The sign-in, password reset, and sign-up actions weight `unread_input` at 90, so a request whose body Oluso can't read
whole is blocked there. That stops an attacker from padding a sign-in past the size limit to hide what's in it. If one
of these forms takes a file, such as a profile photo, raise `MAX_BODY` above your largest upload, or lower that weight
in the action. The PHP and WordPress clients send a form without its files, so an upload there always counts as
unread. The two WordPress templates weight it at 50 in `login`, so a registration form that takes a file gets a puzzle
in place of a block.

A phone or desktop app can send its sign-in as a multipart form. That's fine when the parts carry the headers that HTTP
libraries usually add. A part with any other header, or with its value in base64, counts as unread. [How it
works](how-it-works.md#the-request) lists what Oluso reads.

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
| `wordpress` | WordPress sites | Password guessing, reset email floods, comment spam, XML-RPC, and author lists. The paths WordPress serves its readers, and the files its plugins and themes load, don't count as scanning. |
| `woocommerce` | WooCommerce stores | Everything in `wordpress`, plus card testing at the classic checkout, the checkout block, and saved cards, and the store's own sign-in form. |
| `ssh` | Servers that take SSH sign-ins | Password and key guessing, usernames the server doesn't have, one name tried from many addresses, scanners, and anything that isn't an SSH client. It reads the server's sign-in log: see [Server sign-in logs](server-logs.md). |

## Sign-in forms nobody named

A template doesn't know where your sign-in form posts, so its last four routes look for it. A `POST` that looks like a
sign-in gets the `login` action and its limits, with or without an extension such as `.php`. The first three routes
share their counts with `sign-in`. The fourth is for posts that might be sign-ins, and has limits of its own.

| Route | Endings | Finds |
|---|---|---|
| `sign-in-guess` | `login`, `log-in`, `log_in`, `logon`, `signin`, `sign-in`, `sign_in`, `login_check`, `wp-login.php`, and `callback/credentials`, the password sign-in of Auth.js | Any folder: `/shop/login.php`, `/api/v1/auth/login`, `/account/signin`. |
| `session-guess` | `/auth`, `/authenticate`, `/session`, `/sessions`, `/token`, the same five words under `api/`, `auth/authenticate`, `user/authenticate`, `users/authenticate`, `auth/sessions`, `auth/token`, `oauth/token`, `oauth2/token`, `connect/token`, `openid-connect/token`, `auth/local`, and `administrator/index.php`. Also the first seven words of the row above with more after them, as in `login/*` | The whole path for the first five, and any folder for the rest: `/session`, `/api/v1/token`, `/shop/oauth/token`, `/account/login/1`. Only a request with a field named `password`, `passwd`, `pwd`, or `pass`. |
| `unread-sign-in-guess` | The endings of `session-guess` that mean signing in and little else: `/authenticate`, `api/authenticate`, `auth/authenticate`, `user/authenticate`, `users/authenticate`, `auth/local`, and the ones with more after them, as in `login/*` | Only a request whose body Oluso can't read, so it can't look for a password. |
| `unread-guess` | The rest of the endings of `session-guess` | The same, at a path with other uses. |

The words in the second row name other things too. Pages also post to those paths on their own: to restore a session,
which answers 401 to every signed-out visitor, or to refresh a token. A password in the request tells a sign-in from
the rest. The guess would rather miss an odd sign-in page than treat another post as one, so these are left alone:

- A session or token post with no password: `/api/session` on page load, or `/oauth/token` with
  `grant_type=refresh_token` or `client_credentials`.
- Anything after a word for a session or a token: `/api/session/refresh`, `/token/refresh`, `/auth/callback`,
  `/oauth/token/revoke`.
- Such a word in any other folder: `/push/token`, `/chat/sessions`, `/broadcasting/auth`, `/payments/9/authenticate`.
- `/api/auth/session`, where a signed-in page updates its session.

Keep `fields` on `session-guess`. Without it, every page load of a signed-out visitor is a failed sign-in and every
refreshed token is an attempt. Then an address that refreshes 31 tokens in five minutes gets a challenge on every page
for an hour, and a background request can't solve one. When 10 signed-out visitors on one browser build come within an
hour, the 10th and everyone after are blocked at the sign-in form.

Padding doesn't hide a password from `session-guess`. It finds the field behind thousands of others, at any depth of
JSON, and in UTF-16. The request then meets the `login` limits, and most such requests are stopped at once, because
Oluso can't judge everything in them.

A body Oluso can't read at all is harder. It may be over `MAX_BODY`, in another character set, or in a form that parsers
read in different ways. At a path that means signing in, such as `/account/login/1`, `unread-sign-in-guess` treats it as
a sign-in. A body over the size limit is stopped there at once, as it is at `/login`.

At a session or token path, an app that saves a big session sends such a body, and so does someone who hides the
password they are guessing. `unread-guess` tells the two apart by your app's answers. A refusal is a 401, 403, or 429,
or a failure your app reports. Four limits apply:

- `unread-session-ip-failures`: 10 refusals at one address in 15 minutes.
- `unread-session-client-spread`: 10 refusals of one browser build in 15 minutes, from at least 10 addresses, when 80%
  of its posts are refused.
- `unread-session-surge`: 30 refusals in 10 minutes from any address, when 70% of the posts are refused.
- `unread-session-ip-rate`: 600 posts from one address in 15 minutes, whatever the answers. Three people whose pages
  save every 5 seconds send 540.

Past a limit, the next posts get a challenge. It covers only unread posts to these paths, so the rest of your site still
works for everyone. Three things follow from that:

- An app that answers a wrong password with a 200, a 400, or a redirect meets only the last limit, which slows a script
  to 40 guesses a minute and doesn't stop it. Name the path in `sign-in`, which stops every post it can't read.
- A solved puzzle doesn't lift the challenge, because one puzzle would buy a script 30 more guesses. A real client whose
  big posts were refused 10 times waits up to 15 minutes.
- If your site signs everyone out at once, many big saves are refused together. The next ones can get a challenge for up
  to 15 minutes.

Joomla posts everything in its admin area to `administrator/index.php`, uploads too, so an unread post there counts as
one that might be a sign-in.

An access log holds no bodies, so a replay doesn't find the sign-ins at these paths unless `sign-in` names them.

If you delete `session-guess`, delete `unread-sign-in-guess` and `unread-guess` too.

Every route that names its path comes before the guesses, wherever it is in the list. So if a guess takes a form that
isn't a sign-in, add a route for that form's path.

In the `saas` template, the `api` route takes everything under `/api/`. Three more routes, `api-sign-in-guess`,
`api-session-guess`, and `api-unread-sign-in-guess`, come ahead of it for the sign-ins there. They are machine routes as
`api` is, so your customers' own programs can sign in. A server often signs in several times at the same moment, so
`login-ip-pace` and `login-session-pace` don't apply to these three. An unread post to a session or token path under
`/api/` stays on `api`, because a customer's program can send many big ones. There, `api-bad-keys` blocks an address
after 20 refusals in 10 minutes, and nothing counts the posts of an app that answers a wrong password with a 200. If
passwords go to such a path, name it in `sign-in`. If you change the path of `api`, change theirs to match.

In the WordPress templates, the `rest-api` route takes everything under `/wp-json/`, so `rest-sign-in-guess` and
`rest-session-guess` come ahead of it. The second takes `token`, `auth`, `authenticate`, `session`, and `sessions` in
any folder there, as in `/wp-json/jwt-auth/v1/token`, and only from a request that carries a password.

Naming the path is still better, because the guesses cover only the endings they list. They miss a sign-in over GraphQL,
and one that only the query names, as in `/index.php?route=account/login`. Once `sign-in` has your path, delete the
guesses, or keep only the endings your app uses. Before you enforce them, check two things:

- Programs that sign in with a password from one address more than 5 times in 10 seconds, or more than 30 times in five
  minutes. Under `/api/` in the `saas` template, only the second applies. A program can't solve a challenge, so take out
  the ending it uses, or give its path a route of its own.
- `wp-login.php`, if the site isn't on WordPress. With the ending in the list, a bot that posts there more than 5 times
  in 10 seconds meets `login-ip-pace` at its sixth, and a slower one gets 20 answers of 404 before `not-found-spray`
  stops it. Without the ending, every `POST` there counts as scanning: the first gets a challenge, and the fourth a
  block. A `GET` counts as scanning either way.

`init` with no `--template` adds no guess, because it reads your app's own paths. A WordPress site is the exception,
since its plugins add sign-in pages of their own. [How it works](how-it-works.md#limits) covers `path_ends`, `fields`,
and `unread`.

## What your app reports

A template counts outcomes that a status code can't show, so your app reports them: with the `X-Oluso-Outcome`
response header, or with the outcome attribute of your [adapter](adapters.md#telling-oluso-how-a-request-went).

| Outcome | Report it when | Templates |
|---|---|---|
| `card_declined` | The payment processor declines a card. Add the card's fingerprint as the `card` key. | store, saas, marketplace, bookings, woocommerce |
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

## WordPress

Scanners ask every site for `/wp-login.php`, `/wp-json/`, and `/wp-admin/`, so those paths count as scanning unless the
policy names them as routes. On a WordPress site, readers' browsers ask for them all day. The `wordpress` template
names them, along with the folders for uploads, plugins, themes, and WordPress's own scripts, so a PDF viewer or a
search script that a page loads from its plugin's folder is no scan. These still count as scanning: `/.env`,
`/wp-config.php.bak`, `/wp-content/debug.log`, the `readme.txt` or `changelog.txt` of a plugin or theme, and any `POST`
to a file in those folders. PHP files there have [limits of their own](#php-files-in-plugin-and-theme-folders).

`init` with no `--template` writes the same policy when it finds WordPress in the folder. It goes by file and folder
names, such as `wp-login.php` and `wp-content`, and doesn't read PHP. It adds the WooCommerce routes when that plugin's
files are there. If you install plugins at deploy time, use `--template woocommerce`.

The [WordPress plugin](../clients/wordpress/README.md) reports the outcomes these policies count, and names the action
for the forms that a path can't identify. With another adapter, do these yourself:

- Set `TARGET_FIELDS` to `["log", "user_login", "username", "email"]`: the fields that name the account at
  `/wp-login.php` and in WooCommerce's forms.
- Report `failure` for a sign-in at `/wp-login.php` or in WooCommerce's forms that WordPress answers with a 200, and
  `sign_in_failed` for one that fails anywhere else, such as `/wp-admin/admin-ajax.php`.
- Name the action for the requests in [the table below](#what-a-path-cant-show) that need one. An adapter that sees only
  the path can't, so the limits on those requests don't apply.

Before you enforce:

- If WordPress is in a folder, put the folder in front of each path, as in `/blog/wp-login.php`. If a multisite network
  gives each site a folder, add a second route for each path with `/{site}` in front.
- If your permalinks start with `/index.php/`, WordPress serves the REST API at `/index.php/wp-json/`. The routes whose
  names end in `-index` cover it. Add `/index.php` to the paths of your shop's pages, as in `/index.php/checkout/`.
- If your shop's pages have other addresses, change `/checkout/`, `/my-account/`, and the paths under `/my-account/`.
- Put your web server's own addresses in `trusted_networks`. WordPress calls itself, sometimes with the cookies of
  whoever is signed in. If another server builds your pages from the REST API, add its addresses too.
- If nothing you use calls `/xmlrpc.php`, turn it off in your web server. Some mobile apps and backup plugins need it.
- Turn PHP off for `/wp-content/uploads/` in your web server. The template lets readers open files there. A request for
  a server script there, such as `x.php` or `x.phtml/a.png`, counts as scanning, whatever its method. If a plugin of
  yours keeps one there that pages load, add a route for that file.
- If a plugin's pages post to a PHP file of its own under `/wp-content/plugins/`, or a scheduled job calls one, add a
  route for that file. Put it ahead of the `plugin-scripts` routes.
- If your editors write about code, copy the `save-post` route for each custom post type, with its `cookies`. [What
  editors may write](#what-editors-may-write) says what the route does. For links to local addresses, and for a page
  builder that saves through `/wp-admin/admin-ajax.php`, use the plugin's `oluso_action` filter to name `edit_verified`.
  Without it, three saves in an hour of a page with SQL or a link to a local address in it block the editor for the next
  hour. A long page with a form, video, or chat embed saves without it.

WordPress ends each cookie's name with a code for the site, so the templates name only the start:
`wordpress_logged_in_*`. A sender can add made-up cookies that match. For a stricter check, copy the full name from your
browser and put it in `session_keys` instead.

### PHP files in plugin and theme folders

A page may load a few PHP files from a plugin or a theme, such as a search or a stylesheet that PHP writes. Scanners ask
for the same kind of file to find a plugin with a known hole. So the routes `plugin-scripts`, `theme-scripts`, and
`core-php` give these files the `site_scripts` action, which allows less than the rest of the site does:

| Request | What happens |
|---|---|
| A reader's browser asks for a PHP file | It goes through. |
| A script asks for one, with its own user agent or with a browser's user agent and little else | A challenge at the first request. |
| One address asks for more than 5 different PHP files in an hour that don't exist | A challenge on every page for an hour. A person can pass it. |
| One address asks for more than 10 different PHP files in an hour, whatever the site answers | A challenge on those files. A person can pass it. |
| One address asks for more than 10 different files of other kinds in an hour that don't exist, and for hardly any that do | A challenge on every page for an hour. A person can pass it. |
| Anyone asks for something in these folders that the scanner list names, such as `/.env` or `/vendor/phpunit` | It counts as scanning, as it does on the rest of the site. |

The list that ships with Oluso names no plugin's own files. When you read of a hole in a plugin you use, add the file to
`scanner_paths` in your [rule pack](customizing.md) until you've updated the plugin. One request for a plugin's file
that looks like a browser's in every way goes through, because nothing in it tells a scanner from a reader.

The routes reach files up to five folders deep, counting the plugin's or theme's own folder. A deeper one gets
`site_files`, the action for the other files there.

The WordPress plugin sees a request for a PHP file only when the file doesn't exist or loads WordPress itself. To check
the rest, have your web server ask the [sidecar](adapters.md#reverse-proxy) about each request.

### One session in many programs

WordPress calls itself with the cookies of whoever is signed in, for Site Health and the file editor. So a session in
two programs is normal here, and the limits start at the third:

| Programs in one session in an hour | What happens |
|---|---|
| 1 or 2 | The requests go through. |
| 3 to 12 | A challenge, from `session-clone`. A person can pass it. A pass works for one program at one address, so a script can't use the one that a browser got. |
| 13 or more | A block, from `session-clone-many`. A solved puzzle doesn't lift it. It ends by itself once the past hour holds 12 or fewer. |

The first limit is one people can pass because a designer who previews phones in a browser's developer tools changes
programs too. The second leaves room for all of those phones. Chrome 159 offers 13 devices unless you add more. Oluso
leaves out version numbers, so some of them are the same program, and the 13 count as 10. The desktop browser and
WordPress itself make it 12. If your designers add more devices, raise `max`.

### What editors may write

An editor's post may hold SQL, shell commands, scripts, and links to local addresses such as `http://192.168.1.1/`,
which count as attacks everywhere else. Two actions allow for that. They differ in who says that the sender is an
editor:

| Action | Who gets it | What it lets through |
|---|---|---|
| `edit_verified` | Requests for which the plugin names it, after WordPress says that the sign-in is real and that the person can write posts. It names it for posts, pages, patterns, templates, WooCommerce products, and the classic editor's autosaves. | SQL, shell commands, scripts, and links to local addresses |
| `edit` | Requests to save a post or page with a cookie whose name starts with `wordpress_logged_in_`. Nothing has checked the cookie. | SQL, shell commands, and scripts. A link to a local address blocks the save. |

A test domain that security tools use for callbacks blocks the save in both.

With the plugin, someone who is signed in and can't write posts, such as a customer, gets neither. The plugin sends the
two names in [`not_actions`](adapters.md#check-a-request), so the request gets the next route that fits, and every
check. So does a request with a made-up cookie. A customer's own cookie stays in the check, so the limits on their
session still count.

With another adapter, only `edit` applies, and a made-up cookie gets SQL or a script past the content checks where posts
and pages are saved. At the REST paths, 20 saves that WordPress refuses in 10 minutes bring a challenge.
`/wp-admin/post.php` answers a refused save with a redirect, as it does a good one, so nothing counts there. If nobody
uses the classic editor, delete the `save-post-classic` route. If your editors link to local addresses, or write about
code in patterns, templates, or products, have your app check the sign-in and name `edit_verified`. Don't give that
action to a route, because a route can't check anything about a cookie but its name.

A program that posts with an application password sends no cookie, so it gets every check. If one posts about code, give
it a route with the `edit` action and its addresses in `allow_networks`.

### What a path can't show

A route matches on the path, and some on a cookie as well, so these need something else:

| Request | What covers it |
|---|---|
| `/wp-login.php?action=lostpassword` and `?action=register` | The `sign-in` route. Its limits fit all three forms. |
| `/wp-login.php?action=postpass`, which opens a page that has a password | The plugin, which names the `page_password` action. With another adapter it counts as a sign-in, so when more than 30 people at one address open such a page in five minutes, everyone there gets puzzles for an hour. |
| Sign-ins that a plugin or theme adds to the REST API, such as `/wp-json/jwt-auth/v1/token` | `rest-sign-in-guess` and `rest-session-guess`, which go by [how the path ends](#sign-in-forms-nobody-named), and the plugin's `sign_in_failed` for the rest. |
| A theme's sign-in form that posts to `/wp-admin/admin-ajax.php` | The plugin, which reports `sign_in_failed`. Limits on it in `global_limits` count on every path. With another adapter, only the limits every site has. |
| WooCommerce's sign-in, reset, and registration forms, which work on any page | The plugin, which names the `login` action. With another adapter, only posts to `/my-account/` and `/my-account/lost-password/` count. |
| WooCommerce's form for saving a card, which works on any page | The plugin, which names the `save_card` action. With another adapter, only posts to `/my-account/add-payment-method/` count. |
| The classic editor's autosaves, which post to `/wp-admin/admin-ajax.php` | The plugin, which names the `edit_verified` action. With another adapter, name it when the body has `action=heartbeat` and `data[wp_autosave]`, no other form's fields, and your app has checked that an editor is signed in. |
| A request with the fields of two forms, such as a sign-in and a saved card, each with limits that the other lacks | The plugin, which names the `mixed_form` action. The policy blocks it, because no page sends one. |
| `/?wc-ajax=checkout`, on any page | Limits on declined cards in `global_limits`, which count on every path. |
| `/wp-json/wc/store/v1/batch` and `/wp-json/batch/v1`, which can hold 25 payments | The `batch` action. The plugin reports one declined card for the whole request, so one batch with a decline is enough for a puzzle. |
| `/wp-json/wp/v2/users?page=2` and `?include=2` | `users-rate`, which counts requests. The other limits on authors count paths. |
| `/?rest_route=/wp/v2/users`, another address for each REST call | The plugin, which gives the check the address under `/wp-json/`, so the routes and limits there apply. With another adapter, only the limits every site has. |
| `/wp-json/example/v1/login?_method=POST`, sent as a GET, which WordPress runs as a POST | The plugin, which sends the method as the `X-HTTP-Method-Override` header, so the routes for a POST apply. With another adapter, only the routes for a GET. |
| `?rest_route=` at the address of another page, such as `/shop/?rest_route=/wp/v2/users` | The plugin, which names the `mixed_form` action, so the policy blocks it. WordPress answers the REST call there too, and its own links use the home page. With another adapter, only the limits of the page's own route. |
| `/?author=1` | Only the limits every site has, or the rule below. |

If your author pages have names in their addresses, no link on your site asks for an author by number. WordPress answers
one on every page, so this [rule](customizing.md) challenges the requests that do, outside the dashboard and the REST
API:

```json
{
  "id": "acme/author-numbers",
  "version": 1,
  "description": "Asks for an author by number, which gives away a sign-in name.",
  "weight": 60,
  "when": {"all": [
    {"field": "query:author", "op": "matches", "value": "^[0-9]+$"},
    {"not": {"field": "path", "op": "prefix", "value": "/wp-admin/"}},
    {"not": {"field": "path", "op": "prefix", "value": "/wp-json/"}}
  ]},
  "examples": {
    "stops": [{"path": "/", "query": "author=1"}, {"path": "/index.php", "query": "author=1"}],
    "passes": [{"path": "/wp-admin/edit.php", "query": "author=1"},
               {"path": "/wp-json/wp/v2/posts", "query": "author=1"}]
  }
}
```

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
