# Oluso for Go

This module puts Oluso in front of a Go app that uses `net/http`. It asks the Oluso sidecar about each request
before your handler runs, sends the sidecar's answer when the request should stop, and reports how your app answered
the rest. It uses only the standard library and needs Go 1.22 or later.

The sidecar holds the policy, the counters, and the challenge. This module holds none of them, so every instance of
your app that calls the same sidecar shares the same limits.

## Install

```sh
go get github.com/bluman1/oluso/clients/go@v0.1.0
```

## Use it

```go
package main

import (
	"log"
	"net/http"

	oluso "github.com/bluman1/oluso/clients/go"
)

func main() {
	client, err := oluso.New(oluso.Config{
		OnError: func(err error) { log.Print(err) },
	})
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", login)
	log.Fatal(http.ListenAndServe(":8000", client.Middleware(mux)))
}
```

The middleware also answers the challenge path, `/.oluso/challenge`, so wrap the whole app instead of single routes,
and add no route for it. A router that takes `func(http.Handler) http.Handler` middleware can use
`client.Middleware` as it is.

Records go out in the background. To send the last ones before the process ends, call `client.Wait()` after the
server's `Shutdown` returns.

## Settings

| Field | Default | What it does |
|---|---|---|
| `BaseURL` | `http://127.0.0.1:9180` | Where the sidecar listens. |
| `Token` | the `OLUSO_API_TOKEN` environment variable | The sidecar's API token. |
| `Timeout` | 300 ms | The most a check or a record can take. A `POST` to `/.oluso/challenge` gets at least 15 seconds, since the sidecar may ask a [challenge provider](../../docs/adapters.md#challenge-providers) about it. |
| `FailClosed` | `false` | Answer 503 when a check fails, instead of letting the request through. |
| `MaxBody` | 1,000,000 | Bytes of body sent to the sidecar. |
| `OutcomeHeader` | `X-Oluso-Outcome` | The response header that names the outcome. |
| `Action` | none | Returns the policy action, when the URL doesn't identify it. |
| `Target` | none | Returns the account a sign-in or reset is for. |
| `Keys` | none | Returns the policy's keys that the request carries, such as `{"code": coupon}`. |
| `Account` | none | Returns what the signed-in account has proven, for actions with a trust floor. |
| `ClientIP` | the address that connected | Returns the client's address. |
| `Edge` | none | Returns the client's country, AS number, and scheme, when your own edge knows them. |
| `SkipBody` | none | Returns `true` to leave a request's body out of the check. |
| `OnError` | none | Receives each failed check or record. The errors hold no request contents. |
| `HTTPClient` | no proxy, no redirects | An `*http.Client` for a Unix socket or mutual TLS. |

A hook runs before the handler. If a hook parses the form, it uses up the body, so read `r.Body` in the hook only if
you put it back.

### The client's address

`net/http` doesn't read forwarding headers, so behind a proxy every request seems to come from the proxy. Name your
proxies:

```go
clientIP, err := oluso.TrustedProxies("X-Forwarded-For", "10.0.0.0/8")
if err != nil {
	log.Fatal(err)
}
client, err := oluso.New(oluso.Config{ClientIP: clientIP})
```

When one of those proxies connects, the client is the rightmost address in the header that isn't one of them. Any
other peer is the client itself, whatever headers it sends. For a proxy on a Unix socket, the peer has no address, so
write a `ClientIP` function that reads the header your proxy sets.

### Country, network, and scheme

The sidecar doesn't trust the country, AS number, or `X-Forwarded-Proto` headers in a request, because a client can
send its own. If your edge sets those headers itself and removes the client's copies, pass the values with `Edge`:

```go
client, err := oluso.New(oluso.Config{
	Edge: func(r *http.Request) oluso.Edge {
		return oluso.Edge{Country: r.Header.Get("X-Edge-Country"), Scheme: "https"}
	},
})
```

A field you leave out isn't sent.

## Report outcomes and keys

Oluso counts a 401, 403, or 429 as a failure by default. When the status doesn't tell the story, say so before the
handler returns:

```go
func pay(w http.ResponseWriter, r *http.Request) {
	result := processor.Charge(r)
	if !result.OK {
		oluso.SetOutcome(r.Context(), "card_declined")
		oluso.SetKey(r.Context(), "card", result.CardFingerprint)
	}
	// ...
}
```

Your policy has to declare the outcome and the key. You can set the `X-Oluso-Outcome` response header instead of
calling `SetOutcome`. The middleware removes the header before the response leaves. If you do both, `SetOutcome`
wins.

To read the decision, call `oluso.FromContext(r.Context())`. Its second result is `false` when the check failed.

For a check that isn't tied to an HTTP handler, call `client.Check` and `client.Record` yourself.

## When the sidecar fails

A refused connection, a timeout, a status other than 200, or an answer that isn't a decision lets the request
through. The app runs, nothing is recorded, and `OnError` gets the error. A sidecar that hangs adds up to `Timeout`
to each request. To stop requests instead, set `FailClosed`. They get a 503 with `{"error":"Unavailable"}`.

A failed record is reported to `OnError` and not sent again.

## Limits

- The middleware reads up to `MaxBody` bytes of the body before your handler starts. Your handler still reads the
  whole body. A handler that answers while the client is still sending, such as a two-way stream, needs `SkipBody`.
  gRPC bodies are skipped already.
- A body over `MaxBody` reaches the sidecar cut to that size. For that body, one that `SkipBody` leaves out, and one
  the client stops sending partway, the check says that the body isn't complete. The sidecar then
  skips its body checks, reads no account or keys from the body, and adds the `unread_input` signal. If you call `client.Check` yourself,
  set `BodyCut` for such a body.
- Headers go to the sidecar in alphabetical order, because Go doesn't keep the order the client sent.
- The request's headers and body, including cookies and passwords, go to the sidecar. Keep it on the same host, or
  use an `https` URL and a token.
- A handler that panics before it writes is recorded as a 500.
- The wrapped `ResponseWriter` supports `http.Flusher`, `http.Hijacker`, and `http.Pusher` when the server's does, and
  `http.ResponseController`.

## Test

```sh
go vet ./...
go test ./...
```

To also run the integration test against a real sidecar, set its address, and its token if it has one:

```sh
OLUSO_SIDECAR_URL=http://127.0.0.1:9180 OLUSO_API_TOKEN=... go test -run RealSidecar -v .
```
