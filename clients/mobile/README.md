# Oluso for mobile apps

When Oluso challenges a request from an app, the app gets a 429 with a proof-of-work puzzle as JSON. The code here
handles that inside the app's HTTP client: it solves the puzzle, sends the answer, keeps the pass cookie, and repeats
the request once. The caller sees the response to the repeated request.

| Directory | For | Needs |
|---|---|---|
| [`swift`](swift) | iOS 15, macOS 12, tvOS 15, watchOS 8, or newer | `URLSession` and CryptoKit |
| [`kotlin`](kotlin) | Android and the JVM | `java.net`, or OkHttp 4.12 or newer |

At the default difficulty, solving means about 65,000 hashes on average. It runs off the main thread in Swift, and
on the calling thread in Kotlin.

## Swift

In Xcode, choose **File > Add Package Dependencies > Add Local** and pick `clients/mobile/swift`. In a
`Package.swift`, add it by path:

```swift
.package(path: "../oluso/clients/mobile/swift")
```

Keep one client for the app, and use it in place of `URLSession.data(for:)`:

```swift
import Oluso

let client = OlusoClient()

var request = URLRequest(url: URL(string: "https://api.example.com/orders")!)
request.httpMethod = "POST"
request.httpBody = try JSONEncoder().encode(order)
let (data, response) = try await client.data(for: request)
```

| Parameter | Default | What it does |
|---|---|---|
| `session` | `.shared` | The session that sends every request. Its cookie storage keeps the pass. |
| `maxDifficulty` | `24` | The hardest puzzle to solve, in bits. Each bit doubles the work. |

For an app with its own networking layer, `OlusoClient(send:)` takes a function from a `URLRequest` to its data and
response. Cancelling the task stops the solving.

## Kotlin with OkHttp

Copy `Challenge.kt` and `OlusoInterceptor.kt` from `kotlin/src/main/kotlin/oluso` into the app, then add the
interceptor and a cookie jar:

```kotlin
import oluso.OlusoInterceptor
import oluso.PassCookieJar

val client = OkHttpClient.Builder()
    .cookieJar(PassCookieJar())
    .addInterceptor(OlusoInterceptor())
    .build()
```

`PassCookieJar` keeps the pass in memory. If the app has its own `CookieJar`, pass it in, as in
`PassCookieJar(appJar)`, and it gets every other cookie. A jar that already keeps all cookies works alone.

Use `addInterceptor`, not `addNetworkInterceptor`, because a network interceptor can send a request once only.
Cancelling the call stops the solving.

## Kotlin without OkHttp

Copy `Challenge.kt` and `OlusoClient.kt` into the app. Keep one client, and call it off the main thread:

```kotlin
import oluso.OlusoClient

val client = OlusoClient()

val response = client.send(OlusoClient.Request(
    URI("https://api.example.com/orders"), "POST",
    mapOf("Content-Type" to "application/json"), order.toByteArray()))
```

`OlusoClient` takes `maxDifficulty`, a `CookieManager`, and timeouts. The Kotlin code reads the puzzle with a small
JSON reader of its own, so it needs no library.

## What comes back

| The server sends | The caller gets |
|---|---|
| Anything other than a 429 | That response |
| A 429 with no puzzle, such as "Too many attempts" | That response |
| A 429 with a puzzle | The response to the repeated request |
| A 429 with a puzzle, twice | The second 429 |
| A puzzle, then three refused answers or a network error | The first 429 |

A refused answer comes with a fresh puzzle, and the client solves that one, up to three in all. Requests challenged at
the same time share one answer.

## Challenge providers

A site can use a service such as Cloudflare Turnstile in place of the puzzle. These clients can't answer that, so the
caller gets the 429 as it came. The body's `challenge.provider` holds the service's name, its site key, and what else
its widget needs. The app has to show the widget itself, such as in a web view, and load its script from an address in
the app's own code, never the one in the response. Then it posts `{"token": ..., "provider_token": ...}` to
`challenge.submit` with the same `User-Agent` and on the same network as its requests. The pass comes back in a cookie,
which the app's HTTP client has to keep. [Adapters](../../docs/adapters.md#challenge-providers) describes the fields.

## Limits

- A pass belongs to one network and one program. A phone that moves between networks can be challenged again, and an
  app that changes its `User-Agent` between requests loses its pass. The answer goes out with the request's own
  `User-Agent`.
- Oluso sends the puzzle as a page, not JSON, to a `GET` whose `Accept` header names `text/html`. Ask for
  `application/json`.
- A body that streams (`httpBodyStream`, or OkHttp's one-shot and duplex bodies) can't be sent twice, so that request
  gets the 429.
- The answer goes only to the address that sent the puzzle: the same scheme, host, and port.
- When a redirect leads to another scheme, host, or port, the clients drop the `Cookie` and `Authorization` headers and
  don't send the pass there. The exception is OkHttp, which follows its own rules: its cookie jar gives a host's cookies
  to every port. A function passed to Swift's `OlusoClient(send:)` handles redirects itself.
- The `java.net` client follows five redirects at most, and doesn't follow one from HTTPS to HTTP.

## Run the tests

`fixtures/challenge-vectors.json` holds puzzles and answers that Oluso's own Python code worked out. Both solvers are
tested against it. To write it again after a change to `oluso/challenge.py`:

```sh
python clients/mobile/fixtures/generate.py
```

Swift:

```sh
swift test --package-path clients/mobile/swift
```

Kotlin, in Docker, with the official Gradle image:

```sh
docker run --rm -v "$PWD/clients/mobile:/src:ro" gradle:9.8.1-jdk21 sh -c \
  'mkdir /tmp/mobile && cp -r /src/kotlin /src/fixtures /tmp/mobile && cd /tmp/mobile/kotlin && gradle --no-daemon test'
```

Both suites also run against the real challenge code when `OLUSO_TEST_APP_URL` names a running
`clients/browser/test/challenge_app.py`. Start it fresh for each run, because its limits count for a minute.
