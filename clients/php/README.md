# Oluso for PHP

This package puts Oluso in front of a PHP app. It asks the Oluso sidecar about each request before your code runs,
sends the sidecar's answer when the request should stop, and reports how your app answered the rest. It works with
plain PHP, with a PSR-15 framework, and with Laravel. For WordPress, use the plugin in `clients/wordpress`.

It needs PHP 8.1 or later with the `curl` and `json` extensions, and no other packages. It uses `curl` because
`curl` can limit the whole call to a number of milliseconds. A PHP stream's timeout covers each read instead, so a
slow sidecar could hold a page for much longer.

## Install

With Composer, point your project at a copy of this folder:

```json
{
    "repositories": [{"type": "path", "url": "../oluso/clients/php"}],
    "require": {"oluso/client": "*@dev"}
}
```

Without Composer, copy the `src` folder and load `src/autoload.php`.

## Plain PHP

Start the guard before your app prints anything, such as at the top of `index.php`:

```php
require __DIR__ . '/oluso/src/autoload.php';

$oluso = Oluso\Guard::start([
    'token' => 'your-api-token',
]);
```

When the request should stop, `start` sends the answer and exits. Otherwise it returns an exchange, and records the
response when the script ends.

```php
$result = charge($_POST['payment_method']);
if (!$result->ok) {
    $oluso->setOutcome('card_declined');
    $oluso->setKey('card', $result->fingerprint);
}
```

To guard several scripts that share no entry point, start it from a file named in PHP's `auto_prepend_file` setting.

## Laravel

Add the middleware to the end of the global stack in `bootstrap/app.php`. There it runs after `TrustProxies`, so it
sees the client's real address:

```php
->withMiddleware(function (Middleware $middleware): void {
    $middleware->append(\Oluso\LaravelMiddleware::class);
})
```

Put the settings in `config/services.php`:

```php
'oluso' => [
    'base_url' => env('OLUSO_BASE_URL', 'http://127.0.0.1:9180'),
    'token' => env('OLUSO_API_TOKEN', ''),
],
```

Then give them to the client in the `register` method of `AppServiceProvider`. Hooks go here too, because a cached
configuration can't hold a closure. They receive the Laravel request:

```php
$this->app->singleton(\Oluso\Client::class, fn () => new \Oluso\Client([
    ...config('services.oluso'),
    'keys' => fn (\Illuminate\Http\Request $request) => ['code' => $request->input('coupon')],
]));
```

In a controller, the exchange is in the request's attributes:

```php
$request->attributes->get('oluso')?->setOutcome('card_declined');
```

The record goes out in the middleware's `terminate` method, which Laravel calls after the response is sent when the
server uses FastCGI.

## PSR-15

`Oluso\Psr15Middleware` needs a PSR-17 response factory and stream factory, which your framework already has. Make
it the outermost middleware, so it wraps the whole app:

```php
$app->add(new Oluso\Psr15Middleware($client, $responseFactory, $streamFactory));
```

The exchange is in the request's `oluso` attribute. The interfaces come from your framework's `psr/*` packages. This
package doesn't require them, and an app that doesn't use this class doesn't need them.

Under PHP-FPM, Apache, and LiteSpeed the record goes out when the request ends. In a long-running worker, such as
RoadRunner or Swoole, it goes out before the middleware returns, so it adds one short call to each response.

## Settings

`Guard::start` and `Client` take the same array. A misspelled name throws `InvalidArgumentException`.

| Setting | Default | What it does |
|---|---|---|
| `base_url` | `http://127.0.0.1:9180` | Where the sidecar listens. |
| `token` | the `OLUSO_API_TOKEN` environment variable | The sidecar's API token. |
| `timeout_ms` | `300` | The most a check or a record can take, in milliseconds. A `POST` to `/.oluso/challenge` gets at least 15,000, since the sidecar may ask a [challenge provider](../../docs/adapters.md#challenge-providers) about it. |
| `fail_open` | `true` | Let the request through when a check fails. `false` answers 503. |
| `max_body` | `1000000` | Bytes of body sent to the sidecar. |
| `outcome_header` | `X-Oluso-Outcome` | The response header that names the outcome. |
| `action` | none | Returns the policy action, when the URL doesn't identify it. A list of two holds that action and the one to use when the policy lacks it, as in `['bulk_order', 'checkout']`. |
| `not_actions` | none | Returns a list of actions that a route mustn't give this sender, such as `['edit']` for someone your app knows isn't an editor. The sidecar then uses the next route that fits. |
| `target` | none | Returns the account a sign-in or reset is for. |
| `keys` | none | Returns the policy's keys that the request carries, such as `['code' => $coupon]`. |
| `account` | none | Returns what the signed-in account has proven, for actions with a trust floor. |
| `edge` | none | Returns the client's `country`, `asn`, and `scheme`, when your own edge knows them. |
| `logger` | `error_log` | Receives a message for each failed check or record. Messages hold no request contents. |

`action` through `edge` are hooks. The client calls each one before the check, with the framework's request. In
plain PHP, that is an array with `method`, `url`, `host`, `client_ip`, `headers`, `body`, and
`body_complete`. A hook can return
`null`.

An account array can hold `email`, `email_verified`, `phone_verified`, `identity_verified`, `payment_verified`,
`age_days`, and `approved`.

PHP-FPM clears the environment by default, so `OLUSO_API_TOKEN` reaches PHP only when the pool's `env[]` or
`clear_env` setting passes it on.

### The client's address

- Plain PHP and PSR-15 use `REMOTE_ADDR`. Behind a proxy, have the web server set it: use nginx's `realip` module or
  Apache's `mod_remoteip`, and list your proxies there. For PSR-15 you can instead pass a closure as the
  middleware's fourth argument.
- Laravel uses `$request->ip()`. Name your proxies with `$middleware->trustProxies(at: [...])` in
  `bootstrap/app.php`. If you trust every proxy with `'*'`, a client that reaches the app directly can choose its
  own address.

### Country, network, and scheme

The sidecar doesn't trust the country, AS number, or `X-Forwarded-Proto` headers in a request, because a client can
send its own. If your edge sets those headers itself and removes the client's copies, pass the values with `edge`:

```php
'edge' => fn (array $request) => [
    'country' => $_SERVER['HTTP_X_EDGE_COUNTRY'] ?? null,
    'scheme' => 'https',
],
```

A field that is missing or empty isn't sent.

## Report outcomes and keys

Oluso counts a 401, 403, or 429 as a failure by default. When the status doesn't tell the story, call `setOutcome`
on the exchange, or set the `X-Oluso-Outcome` response header. The client removes the header before the response
leaves. If you do both, `setOutcome` wins. Report what the app learned with `setKey`. Your policy has to declare the
outcome and the key. The sidecar ignores an outcome it doesn't declare. To have something else count then, pass it as
the second argument, as in `setOutcome('card_declined', 'failure')`.

The exchange's `decision` holds the `reference`, the `verdict`, `enforced`, and `failed`, which is `true` when the
check itself failed.

In plain PHP, the guard removes the header through `header_register_callback`, and PHP keeps only one callback. If
your app registers its own, use `setOutcome` instead of the header.

## When the sidecar fails

A refused connection, a timeout, a status other than 200, an answer that isn't a decision, or a hook that throws
lets the request through. The app runs, nothing is recorded, and the logger gets one line. A sidecar that hangs adds
up to `timeout_ms` to each request. To stop requests instead, set `fail_open` to `false`. They get a 503 with
`{"error":"Unavailable"}`.

A failed record is logged and not sent again.

## Limits

- PHP doesn't keep the original of a `multipart/form-data` body. The client puts one together from the parsed fields
  and the file names, and leaves the file contents out. PHP changes dots and spaces in field names to underscores.
- A PSR-7 body that can be read once is left alone, and the check goes without it.
- A body over `max_body` reaches the sidecar cut to that size. For that body, an upload, a body the client can't read,
  and a form that PHP drops for being over `post_max_size`, the check says that the body isn't complete.
  The sidecar then skips its body checks, reads no account or keys from the body, and adds the `unread_input` signal.
  For a sign-in or coupon form that takes a file, pass `target` and `keys` yourself.
- PHP joins repeated headers or keeps one of them before the client sees them.
- PHP-FPM and LiteSpeed send the response before the record. Under Apache's `mod_php`, the end of the response can
  wait for the record, up to `timeout_ms`.
- The request's headers and body, including cookies and passwords, go to the sidecar. Keep it on the same host, or
  use an `https` URL and a token.

## Test

The tests start a fake sidecar and a small site with PHP's built-in server. To run them where PHP is installed, use
`php tests/run.php`. To run them in Docker, use this command from the `clients` folder:

```sh
docker run --rm --network none -v "$PWD":/clients:ro php:8.1-cli php /clients/php/tests/run.php
```

The PSR-15 and Laravel tests use small stand-ins for those interfaces. To check a framework version, install the
middleware in an app that uses it.
