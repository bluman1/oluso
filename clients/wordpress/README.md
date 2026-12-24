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
| `oluso_action` | The policy action, when the URL doesn't identify it. |
| `oluso_target` | The account a sign-in or reset is for. The default is WordPress's own `log` or `user_login` field. |
| `oluso_keys` | The policy's keys that the request carries, such as `['code' => $coupon]`. |
| `oluso_account` | What the account has proven, for actions with a trust floor. WordPress hasn't loaded the user yet. |
| `oluso_edge` | The client's `country`, `asn`, and `scheme`, when your own edge knows them. |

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
| A sign-in fails (`wp_login_failed`) | `failure` | |
| A payment fails in the shopper's own request | `card_declined` | `card`, when the gateway has a fingerprint |

Your policy has to declare `card_declined` and `card`. The `store` template does.

The plugin counts a payment as failed when the order the shopper sent to payment moves to the Failed status, or was
already Failed and stays there after another attempt. It follows the classic checkout, the checkout block, and the
page for paying an existing order. A failure that the payment service reports later through a webhook isn't counted,
because the request comes from the service and not from the shopper.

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
- Files the web server serves itself, such as images, aren't checked.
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
- A failed sign-in is recorded as `failure`.
- A declined test card is recorded as `card_declined` in the classic checkout, the checkout block, and the page for
  paying an existing order, on the first attempt and on the second.
- Your gateway's fingerprint arrives as the `card` key.
