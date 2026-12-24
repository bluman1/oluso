package oluso

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
)

type contextKey struct{}

// exchange is one request's decision and what the app says about it.
type exchange struct {
	decision *Decision // nil when the check failed
	mu       sync.Mutex
	outcome  string
	keys     map[string]string
}

func exchangeFrom(ctx context.Context) *exchange {
	x, _ := ctx.Value(contextKey{}).(*exchange)
	return x
}

// FromContext returns the decision on the request that ctx belongs to, and false when there is none: outside the
// middleware, or when the check failed and the request was let through.
func FromContext(ctx context.Context) (Decision, bool) {
	if x := exchangeFrom(ctx); x != nil && x.decision != nil {
		return *x.decision, true
	}
	return Decision{}, false
}

// SetOutcome says how the request went when the status doesn't, such as "failure" or an outcome the policy
// declares. Call it before the handler returns. It wins over the outcome header.
func SetOutcome(ctx context.Context, outcome string) {
	if x := exchangeFrom(ctx); x != nil {
		x.mu.Lock()
		x.outcome = outcome
		x.mu.Unlock()
	}
}

// SetKey reports a key the app learned while answering, such as the fingerprint of a declined card. Call it before
// the handler returns.
func SetKey(ctx context.Context, name, value string) {
	if x := exchangeFrom(ctx); x != nil {
		x.mu.Lock()
		if x.keys == nil {
			x.keys = map[string]string{}
		}
		x.keys[name] = value
		x.mu.Unlock()
	}
}

// Middleware checks each request before next runs, and records the response after next returns.
func (c *Client) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		decision, err := c.Check(r.Context(), c.request(r))
		if err != nil {
			c.failed(err)
			if c.cfg.FailClosed {
				send(w, &Answer{Status: http.StatusServiceUnavailable, Body: `{"error":"Unavailable"}`,
					Headers: [][2]string{{"Content-Type", "application/json"}, {"Cache-Control", "no-store"}}})
				return
			}
		} else if decision.Stop {
			send(w, decision.Answer)
			return
		}
		x := &exchange{decision: decision}
		wrapped, rec := wrap(w, c.cfg.OutcomeHeader)
		returned := false
		defer func() {
			rec.takeOutcome() // a handler that wrote nothing sends its headers after this returns
			if decision == nil || !decision.ShouldRecord || decision.Reference == "" {
				return
			}
			status := rec.status
			if status == 0 {
				status = http.StatusOK
				if !returned { // the handler panicked, and the server drops the connection
					status = http.StatusInternalServerError
				}
			}
			c.background(r.Context(), x.record(status, rec.outcome))
		}()
		next.ServeHTTP(wrapped, r.WithContext(context.WithValue(r.Context(), contextKey{}, x)))
		returned = true
	})
}

func (x *exchange) record(status int, headerOutcome string) Record {
	x.mu.Lock()
	defer x.mu.Unlock()
	rec := Record{Reference: x.decision.Reference, Status: status, Outcome: x.outcome}
	if rec.Outcome == "" {
		rec.Outcome = headerOutcome
	}
	if len(x.keys) > 0 {
		rec.Keys = make(map[string]string, len(x.keys))
		for k, v := range x.keys {
			rec.Keys[k] = v
		}
	}
	return rec
}

// send writes an answer in the sidecar's place. The length and connection headers belong to this connection, so
// net/http sets those itself.
func send(w http.ResponseWriter, a *Answer) {
	h := w.Header()
	seen := map[string]bool{"Set-Cookie": true} // always added: the app's own cookies stay
	for _, pair := range a.Headers {
		name := http.CanonicalHeaderKey(pair[0])
		switch {
		case name == "Content-Length" || name == "Transfer-Encoding" || name == "Connection":
		case seen[name]:
			h.Add(name, pair[1])
		default:
			h.Set(name, pair[1])
			seen[name] = true
		}
	}
	w.WriteHeader(a.Status)
	io.WriteString(w, a.Body)
}

// request builds the check for r. It leaves r with a body the app can read in full.
func (c *Client) request(r *http.Request) Check {
	req := Check{Method: r.Method, URL: requestURL(r), Host: r.Host, Headers: headerPairs(r)}
	if c.cfg.ClientIP != nil {
		req.ClientIP = c.cfg.ClientIP(r)
	} else if peer := peerAddr(r); peer.IsValid() {
		req.ClientIP = peer.String()
	}
	req.Body, req.BodyCut = c.readBody(r)
	if c.cfg.Action != nil {
		req.Action = c.cfg.Action(r)
	}
	if c.cfg.Target != nil {
		req.Target = c.cfg.Target(r)
	}
	if c.cfg.Keys != nil {
		req.Keys = c.cfg.Keys(r)
	}
	if c.cfg.Account != nil {
		req.Account = c.cfg.Account(r)
	}
	if c.cfg.Edge != nil {
		req.Edge = c.cfg.Edge(r)
	}
	return req
}

// requestURL is the path and query as the client sent them. An absolute request target loses its scheme and host.
func requestURL(r *http.Request) string {
	raw := r.RequestURI
	if raw == "" {
		return r.URL.RequestURI()
	}
	if strings.HasPrefix(raw, "/") || raw == "*" {
		return raw
	}
	if _, rest, found := strings.Cut(raw, "://"); found {
		if i := strings.IndexAny(rest, "/?"); i >= 0 {
			if rest[i] == '?' {
				return "/" + rest[i:]
			}
			return rest[i:]
		}
	}
	return "/"
}

// headerPairs lists the headers by name. Go keeps the values of a repeated header in order, but not the order of
// the names.
func headerPairs(r *http.Request) [][2]string {
	names := make([]string, 0, len(r.Header))
	for name := range r.Header {
		names = append(names, name)
	}
	sort.Strings(names)
	pairs := [][2]string{{"Host", r.Host}} // Go moves these two out of r.Header
	if r.ContentLength > 0 && r.Header.Get("Content-Length") == "" {
		pairs = append(pairs, [2]string{"Content-Length", strconv.FormatInt(r.ContentLength, 10)})
	}
	for _, name := range names {
		for _, value := range r.Header[name] {
			pairs = append(pairs, [2]string{name, value})
		}
	}
	return pairs
}

// readBody returns the body, or as much of it as shows that it is over MaxBody, and whether any of it is missing.
func (c *Client) readBody(r *http.Request) ([]byte, bool) {
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return nil, false
	}
	// A gRPC client can wait for an answer before it sends the rest, so reading ahead would hang both.
	if r.Method == http.MethodConnect || strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/grpc") ||
		(c.cfg.SkipBody != nil && c.cfg.SkipBody(r)) {
		return nil, true
	}
	head, err := io.ReadAll(io.LimitReader(r.Body, int64(c.cfg.MaxBody)+1))
	var rest io.Reader = r.Body
	if err != nil {
		rest = failingReader{err}
	}
	r.Body = replayedBody{io.MultiReader(bytes.NewReader(head), rest), r.Body}
	return head, err != nil
}

// replayedBody is what the check read, then the rest of the original body.
type replayedBody struct {
	io.Reader
	io.Closer
}

type failingReader struct{ err error }

func (f failingReader) Read([]byte) (int, error) { return 0, f.err }

// peerAddr is the address that connected, or the zero Addr for a peer without one, such as a Unix socket.
func peerAddr(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap().WithZone("")
}

// TrustedProxies returns a ClientIP hook for an app behind reverse proxies. When the peer is in one of the
// networks, the client is the rightmost address in the header that isn't, because a client can write anything at
// the left. Any other peer is the client.
func TrustedProxies(header string, networks ...string) (func(*http.Request) string, error) {
	prefixes := make([]netip.Prefix, 0, len(networks))
	for _, n := range networks {
		prefix, err := netip.ParsePrefix(n)
		if err != nil {
			addr, addrErr := netip.ParseAddr(n)
			if addrErr != nil {
				return nil, fmt.Errorf("oluso: %q isn't an address or a network", n)
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		prefixes = append(prefixes, prefix)
	}
	ours := func(addr netip.Addr) bool {
		for _, p := range prefixes {
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}
	return func(r *http.Request) string {
		peer := peerAddr(r)
		if !peer.IsValid() {
			return ""
		}
		entries := strings.Split(strings.Join(r.Header.Values(header), ","), ",")
		if !ours(peer) {
			return peer.String()
		}
		for i := len(entries) - 1; i >= 0; i-- {
			addr, err := netip.ParseAddr(strings.TrimSpace(entries[i]))
			if err != nil {
				break
			}
			if addr = addr.Unmap(); !ours(addr) {
				return addr.String()
			}
		}
		return peer.String()
	}, nil
}
