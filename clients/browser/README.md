# Oluso for browsers

When Oluso challenges a page load, the browser gets a page that solves the puzzle. When it challenges a `fetch` call,
the call gets a 429 with the puzzle as JSON. This script handles that case: it solves the puzzle, sends the answer,
and repeats the request once. The caller sees the response to the repeated request.

It has no dependencies. At the default difficulty, solving took about 0.02 seconds in Chrome on a 2023 laptop.

## Install

Copy `oluso.js` to your site and import it as a module:

```html
<script type="module">
  import { install } from "/js/oluso.js";
  install();
</script>
```

For a page without modules, copy `oluso.classic.js`, which sets `Oluso`:

```html
<script src="/js/oluso.classic.js"></script>
<script>Oluso.install();</script>
```

With a bundler, run `npm install ./oluso/clients/browser` in the folder that holds the cloned repository, and import from
`oluso-shield-browser`.

## Use it

`install()` replaces the page's `fetch`, so every call is covered. It returns a function that puts the old one back.
To cover some calls only, make a separate `fetch`:

```js
import { createFetch } from "oluso-shield-browser";

const api = createFetch();
const response = await api("/api/orders", { method: "POST", body: JSON.stringify(order) });
```

| Option | Default | What it does |
|---|---|---|
| `fetch` | the page's `fetch` | The function to wrap. |
| `maxDifficulty` | `24` | The hardest puzzle to solve, in bits. Each bit doubles the work. |
| `origins` | none | Origins besides the page's own whose challenges to answer, as in `["https://api.example.com"]`. |
| `widget` | none | Shows a [challenge provider's](#challenge-providers) widget and returns its token. |

The script answers challenges from the page's own origin and the ones in `origins`. A 429 from any other server comes
back as it is. Otherwise, any server your page calls could make it solve puzzles or show a widget. List only APIs you
run.

`solve(token, difficulty)` is exported too, for code that sends its own requests.

## Challenge providers

A site can use Cloudflare Turnstile, hCaptcha, or Google reCAPTCHA in place of the puzzle. The 429 then describes the
provider's widget, and your app shows it. Pass `createFetch` or `install` a `widget` function that takes the challenge
and returns the widget's token. With Turnstile, and its script already on the page:

```js
const api = createFetch({
  widget: ({ provider }, { signal }) => {
    let id;
    return new Promise((resolve, reject) => {
      id = turnstile.render("#challenge", {
        sitekey: provider.site_key, action: provider.action, cData: provider.cdata,
        callback: resolve, "error-callback": () => reject(new Error("the widget failed")),
      });
      signal.addEventListener("abort", () => reject(signal.reason));
    }).finally(() => turnstile.remove(id));
  },
});
```

- Never load a script from an address that came in a response. Whoever sends that response could then run code in your
  page. For Turnstile, hCaptcha, and reCAPTCHA, `provider.script` is safe to load: it's from a list in this client, which
  replaces whatever the response says. For any other provider, it's missing, so use an address from your own code.
- `provider.name` says which service it is. Your page's `Content-Security-Policy` has to allow its script.
- Pass `action` and `cdata` on when they're there. Oluso refuses a token that comes back without them.
- When the function throws or returns no token, the caller gets the 429. So does a `fetch` made without `widget`.
- A refused token brings a fresh challenge, and the script calls `widget` again, up to three times in all.
- If the site also allows the puzzle, `widget` is used when you give one, and the puzzle is solved when you don't.
- If the page and the API have different hosts, list the page's host in the policy's `challenge.provider.hosts`, and the
  API's origin in `origins`.

## What comes back

| The server sends | The caller gets |
|---|---|
| Anything other than a 429 | That response |
| A 429 from an origin that isn't the page's or in `origins` | That response, body unread |
| A 429 with no puzzle, such as "Too many attempts" | That response, body unread |
| A 429 with a puzzle | The response to the repeated request |
| A 429 with a provider's challenge | With `widget`, the response to the repeated request. Without it, that 429, body unread. |
| A 429 with a puzzle, twice | The second 429 |
| A puzzle, then three refused answers or a network error | The first 429, body unread |

- A refused answer comes with a fresh puzzle, and the script solves that one, up to three in all.
- Calls challenged at the same time share one answer.
- Aborting a call's `signal` stops its wait, and `fetch` rejects as usual.

## Limits

- The pass is an `HttpOnly` cookie, so the browser has to keep it. A call with `credentials: "omit"` isn't repeated.
- For an API on another subdomain, list it in `origins`, call `fetch` with `credentials: "include"`, and have the API
  send CORS headers on Oluso's responses too, including the preflight for the challenge path. The cookie is
  `SameSite=Lax`, so an API on another site can't use this script.
- A body given as a `ReadableStream` can't be sent twice, so that call gets the 429.
- `XMLHttpRequest` and form submissions don't go through `fetch`.
- The hashing is plain JavaScript on every page, and it pauses every 50 ms so the page keeps drawing. In Chrome on a
  2023 laptop it tried about 3.4 million answers a second, where `crypto.subtle` managed about 0.5 million.

## Run the tests

```sh
OLUSO_PYTHON=.venv/bin/python npm --prefix clients/browser test
```

`OLUSO_PYTHON` names a Python 3.10 or newer, and `python3` is the default. The tests start a small app behind Oluso
and solve its real puzzles. After a change to `oluso.js`, run `npm run build` to update `oluso.classic.js`.
