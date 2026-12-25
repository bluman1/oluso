# Oluso for WordPress

This plugin puts Oluso in front of a WordPress site. It asks the Oluso sidecar about each request before the theme
and other plugins act on it, sends the sidecar's answer when the request should stop, and reports how WordPress
answered the rest. It also reports failed sign-ins, and with WooCommerce, declined cards.

It needs WordPress 5.4 or later and PHP 8.1 or later with the `curl` extension. The sidecar runs on the same server,
so this suits a site on a server you control.

## Install

1. Copy the `oluso` folder to `wp-content/plugins/`.
1. Add the settings to `wp-config.php`, above the line that includes `wp-settings.php`:

   ```php
   define('OLUSO_API_TOKEN', 'your-api-token');
   ```

1. Activate **Oluso** on the **Plugins** page.

To keep anyone from switching it off in the admin, install it as a must-use plugin instead. Copy the `oluso` folder
to `wp-content/mu-plugins/`, and add a file next to it named `oluso-loader.php`:

```php
<?php
require WPMU_PLUGIN_DIR . '/oluso/oluso.php';
```

## Policy

Give the sidecar a policy that names WordPress's own paths. Without one, your readers' requests to `/wp-json/` and
`/wp-admin/admin-ajax.php` count as scanning. In your WordPress folder, run:

```sh
python -m oluso init --out oluso-policy.json
```

`python -m oluso init --template wordpress` writes the same policy anywhere, and `--template woocommerce` adds a store's
checkouts. [Starter policies](../../docs/templates.md#wordpress) says what to change before you enforce it.

## Settings

Settings are constants in `wp-config.php`. The plugin has no settings page, so a stolen admin account can't point it
at another server from the dashboard.

| Constant | Default | What it does |
|---|---|---|
| `OLUSO_BASE_URL` | `http://127.0.0.1:9180` | Where the sidecar listens. |
| `OLUSO_API_TOKEN` | the environment variable of the same name | The sidecar's API token. |
| `OLUSO_TIMEOUT_MS` | `300` | The most a check or a record can take, in milliseconds. A `POST` to `/.oluso/challenge` gets at least 15,000, since the sidecar may ask a [challenge provider](../../docs/adapters.md#challenge-providers) about it. |
| `OLUSO_FAIL_OPEN` | `true` | Let the request through when a check fails. `false` answers 503. |
| `OLUSO_MAX_BODY` | `1000000` | Bytes of body sent to the sidecar. |
| `OLUSO_OUTCOME_HEADER` | `X-Oluso-Outcome` | The response header that names the outcome. |

A setting with a value that can't work is written to the PHP error log, and requests go unchecked until you fix it.

### Filters

The plugin checks the request at the start of `plugins_loaded`, so add these filters in a must-use plugin or in a
plugin's main file. A theme's `functions.php` loads too late. Each filter's last argument is an array with the
request's `method`, `url`, `host`, `client_ip`, `headers`, `body`, and
`body_complete`.

| Filter | Returns |
|---|---|
| `oluso_client_ip` | The client's address. |
| `oluso_action` | The policy action, when the URL doesn't identify it. The first argument is the plugin's own answer, from the table below, or `null`. |
| `oluso_target` | The account a sign-in, reset, or registration is for. The default is WordPress's own `log` or `user_login` field, or the field that names the account in WooCommerce's form. |
| `oluso_keys` | The policy's keys that the request carries, such as `['code' => $coupon]`. |
| `oluso_account` | What the account has proven, for actions with a trust floor. WordPress hasn't loaded the user yet. |
| `oluso_edge` | The client's `country`, `asn`, and `scheme`, when your own edge knows them. |

The plugin names the action for these requests, because their paths don't tell them from others. The action takes the
place of the one the path's route has, so your policy needs these names.

| Request | Action |
|---|---|
| WooCommerce's sign-in, reset, or registration form, which WooCommerce accepts on any page | `login` |
| WooCommerce's form for saving a card, which it accepts on any page | `save_card` |
| One of those account forms together with a saved card, a comment, or a REST call named with `?rest_route=` | `mixed_form` |
| A REST call named with `?rest_route=` at the address of another page, such as `/shop/?rest_route=/wp/v2/users` | `mixed_form` |
| The password of a protected page, which posts to `wp-login.php?action=postpass` | `page_password` |
| A post, page, pattern, template, or product that an editor saves, or the classic editor's autosave, which goes to `admin-ajax.php` | `edit_verified` |

The `woocommerce` template has all of them, and the `wordpress` template has all but `save_card`. The policy blocks
`mixed_form`: no page sends one, and a script could use one half of it to get around the limits on the other. If code of
yours calls the REST API with `?rest_route=`, have it use the home page's address, as WordPress does.

If your policy is older than the plugin, it may lack some of these names. The plugin sends an older name along, and the
sidecar uses that one when the policy lacks the first:

| Name | Used in its place |
|---|---|
| `mixed_form`, `page_password` | `login`, with its limits on sign-ins |
| `edit_verified` | `edit` |

Any other name that the policy lacks counts as `default`. Write a new policy with `init`, or copy the actions from the
template, to get the newer ones.

The policy's own routes let some saves through by the name of the sign-in cookie, which anyone can send. So when a
request could change something and doesn't come from someone who can write posts, the plugin tells the sidecar that no
route may give it `edit` or `edit_verified`. The request then gets the next route that fits, with that route's own
limits. This needs a sidecar as new as the plugin. An older one ignores it, so update the sidecar first.

`edit_verified` lets a request hold what counts as an attack anywhere else, so the plugin names it last, and only after
WordPress says that the sign-in cookie is real and that the person can write posts. When the plugin can't ask, the
request gets every check. A page builder may save through `admin-ajax.php` as well. If your editors write about SQL or
link to local addresses, name `edit_verified` for its saves. Keep both checks in this example, because anyone can send
the builder's action name:

```php
add_filter('oluso_action', function (?string $action): ?string {
    $saves = defined('DOING_AJAX') && ($_POST['action'] ?? '') === 'your_builder_save';
    return $action === null && $saves && oluso_is_editor() ? 'edit_verified' : $action;
});
```

`oluso_is_editor()` says whether the request has the cookie of someone who can write posts. Use it here because
WordPress hasn't loaded the user yet. The answer is `false` when WordPress can't check the cookie.

### What the plugin changes in a check

The sidecar sees each request as it came, with three exceptions:

- WordPress answers the same REST call at `/wp-json/wp/v2/users` and at `/?rest_route=/wp/v2/users`. The plugin sends
  the first address for both, so the routes and limits for that path apply. It does this only for the home page and its
  `index.php`. Every other address stays as it is. On a script such as `wp-login.php`, the parameter does nothing.
- WordPress runs a REST call as the method that `?_method=` names, so a GET with `?_method=POST` can sign someone in. The
  plugin sends that method as the `X-HTTP-Method-Override` header, in place of any the client sent, so the routes for a
  POST apply.
- The plugin takes the `wordpress_logged_in_` cookie out of a request that could change something when WordPress says
  that the cookie isn't real, or can't check it. A real one stays, whoever it belongs to, so the limits on that session
  count.

The sidecar doesn't trust the country, AS number, or `X-Forwarded-Proto` headers in a request, because a client can
send its own. If your web server ends HTTPS itself, tell the sidecar the scheme:

```php
add_filter('oluso_edge', fn (array $edge): array => ['scheme' => is_ssl() ? 'https' : 'http']);
```

### The client's address

WordPress has no setting for trusted proxies, and the plugin uses `REMOTE_ADDR`. Behind a proxy or a CDN, have the
web server set it: use nginx's `realip` module or Apache's `mod_remoteip`, and list your proxies there. Otherwise
every visitor shares the proxy's address and its limits.

## What it reports

| Event | Outcome | Key |
|---|---|---|
| A sign-in fails (`wp_login_failed`) at `wp-login.php`, at `xmlrpc.php`, or in WooCommerce's form | `failure` | |
| A sign-in fails anywhere else, such as a theme's form or a plugin's REST path | `sign_in_failed` | |
| A payment fails in the shopper's own request | `card_declined` | `card`, when the gateway has a fingerprint |

Your policy has to declare `sign_in_failed`, `card_declined`, and `card`. Both templates declare the first, and the
`woocommerce` template declares all three. If the policy is older and lacks `sign_in_failed`, the sidecar counts
`failure`. It ignores any other outcome that the policy doesn't declare.

The plugin counts a payment as failed when the order the shopper sent to payment moves to the Failed status, or was
already Failed and stays there after another attempt. It follows the classic checkout, the checkout block, and the
page for paying an existing order. A failure that the payment service reports later through a webhook isn't counted,
because the request comes from the service and not from the shopper. A request that holds many payments, such as a
call to `/wp-json/wc/store/v1/batch`, reports one `card_declined` when any of them moves the order to Failed.

WooCommerce has no card fingerprint of its own. When the order has a saved card whose token class has a
`get_fingerprint` method, the plugin sends that value. For any other gateway, return the fingerprint from a filter:

```php
add_filter('oluso_card_fingerprint', function (string $fingerprint, WC_Order $order): string {
    return $fingerprint !== '' ? $fingerprint : (string) $order->get_meta('_your_gateway_card_fingerprint');
}, 10, 2);
```

Return the processor's fingerprint, never a card number.

To report something else, use these actions any time before the request ends. An outcome you set wins over the ones
in the table:

```php
do_action('oluso_outcome', 'invalid_code');
do_action('oluso_key', 'code', $coupon);
```

`oluso_exchange()` returns the exchange, or `null` when the request wasn't checked. Its `decision` holds the
`reference` and the `verdict`.

## When the sidecar fails

A refused connection, a timeout, or an answer that isn't a decision lets the request through and writes one line to
the PHP error log, without the request's contents. A sidecar that hangs adds up to `OLUSO_TIMEOUT_MS` to each
request. To stop requests instead, set `OLUSO_FAIL_OPEN` to `false`. Everyone, administrators included, then gets a
503 while the sidecar is down.

## Limits

- A page cache that answers before WordPress loads plugins, in the web server, a CDN, or `advanced-cache.php`, also
  answers before the plugin. Those requests aren't checked.
- Files the web server serves itself, such as images, aren't checked. Neither is a PHP file of a plugin or theme that
  runs without loading WordPress. To check those too, have your web server
  [ask the sidecar](../../docs/adapters.md#reverse-proxy) about each request.
- WP-CLI and WP-Cron requests aren't checked. That includes a request someone else sends to `wp-cron.php`.
- A gateway that declines a card and leaves the order Pending isn't counted. Report it with `oluso_outcome`.
- On the page for paying an existing order, an attempt that the gateway's own form check turns away counts as
  declined when the order had already failed.
- An upload reaches the sidecar as its fields and file names, without the file contents, and marked as not complete.
  The sidecar then skips its body checks for that request and adds the `unread_input` signal.
- PHP-FPM and LiteSpeed send the response before the record. Under Apache's `mod_php`, the end of the response can
  wait for the record, up to `OLUSO_TIMEOUT_MS`.

## Develop and test

The `oluso/client` folder is a copy of `clients/php/src`. After you change the original, run `./sync.sh`. The tests
fail when the two differ.

The tests start a fake sidecar and a stand-in for WordPress with PHP's built-in server. Run `php tests/run.php`, or
use Docker from the `clients` folder:

```sh
docker run --rm --network none -v "$PWD":/clients:ro php:8.1-cli php /clients/wordpress/tests/run.php
```

The stand-in has only the hooks the plugin uses. Check these in a real WordPress install with WooCommerce:

- The plugin activates, and a stopped request gets the sidecar's answer on the front end, `wp-login.php`,
  `admin-ajax.php`, and the REST API.
- A challenge page loads, and solving it lets the browser through.
- A failed sign-in is recorded as `failure`. One in a theme's own form, or at a plugin's REST path, is recorded as
  `sign_in_failed`.
- A failed sign-in, a reset, and a registration in WooCommerce's forms reach the sidecar as `login`, with the
  account, from the account page, the checkout page, and the home page. Saving a card reaches it as `save_card`.
- An autosave in the classic editor reaches the sidecar as `edit_verified`, and other calls to `admin-ajax.php` don't.
  The same request with a made-up `wordpress_logged_in_` cookie doesn't either.
- An editor can save a post, a pattern, a template, and a product with `<a href="http://192.168.1.1/">` in it, in the
  block editor and in the classic one.
- The same save with a customer's cookie, or a made-up one, is blocked.
- The password of a protected page reaches the sidecar as `page_password`, and a sign-in at the same address doesn't.
- A call to `/?rest_route=/wp/v2/users` reaches the sidecar as `/wp-json/wp/v2/users`. One to
  `/sample-page/?rest_route=/wp/v2/users` keeps its address and reaches it as `mixed_form`.
- A GET to `/wp-json/wp/v2/users?_method=POST` reaches the sidecar with `X-HTTP-Method-Override: POST`.
- The dashboard, the block editor, and the shop work with permalinks set to **Plain**, where every REST call uses
  `?rest_route=`. None of their calls reaches the sidecar as `mixed_form`.
- A declined test card is recorded as `card_declined` in the classic checkout, the checkout block, and the page for
  paying an existing order, on the first attempt and on the second.
- A batch with two test cards, where the first is declined, is recorded as `card_declined`.
- Your gateway's fingerprint arrives as the `card` key.
