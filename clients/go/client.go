// Package oluso puts Oluso in front of a Go app. It asks the Oluso sidecar about each request, sends the sidecar's
// answer when the request should stop, and reports how the app answered the rest.
//
//	client, err := oluso.New(oluso.Config{})
//	if err != nil {
//		log.Fatal(err)
//	}
//	http.ListenAndServe(":8000", client.Middleware(mux))
package oluso

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	DefaultBaseURL       = "http://127.0.0.1:9180"
	DefaultTimeout       = 300 * time.Millisecond
	DefaultMaxBody       = 1_000_000
	DefaultOutcomeHeader = "X-Oluso-Outcome"

	// challengeTimeout is for an answer to a challenge, which the sidecar may ask a challenge provider about.
	challengeTimeout = 15 * time.Second

	maxAnswer      = 8 << 20 // bytes read of a sidecar response
	pendingRecords = 256     // records sent in the background at once
)

// ErrUnknownReference is what Record returns when the sidecar doesn't know the reference, or has forgotten it.
var ErrUnknownReference = errors.New("oluso: unknown or expired reference")

// Config holds the settings. The zero value works with a sidecar on this host.
type Config struct {
	BaseURL       string        // where the sidecar listens; DefaultBaseURL when empty
	Token         string        // the API token; the OLUSO_API_TOKEN environment variable when empty
	Timeout       time.Duration // the most a check or a record can take; DefaultTimeout when 0. See checkTimeout.
	FailClosed    bool          // answer 503 when a check fails, instead of letting the request through
	MaxBody       int           // bytes of body sent to the sidecar; DefaultMaxBody when 0
	OutcomeHeader string        // response header that names the outcome; DefaultOutcomeHeader when empty

	// Hooks, each called once per request before the check. All are optional.
	Action   func(*http.Request) string            // the policy action, when the URL doesn't identify it
	Target   func(*http.Request) string            // the account a sign-in or reset is for
	Keys     func(*http.Request) map[string]string // the policy's keys the request carries
	Account  func(*http.Request) *Account          // what the signed-in account has proven
	ClientIP func(*http.Request) string            // the client's address; the peer's address when nil
	Edge     func(*http.Request) Edge              // the country, network, and scheme your own edge vouches for
	SkipBody func(*http.Request) bool              // true to leave a streamed request's body out of the check

	OnError    func(error)  // told about each failed check or record; the errors hold no request contents
	HTTPClient *http.Client // for a Unix socket or mutual TLS; one with no proxy and no redirects when nil
}

// Account is what an account has proven about itself, for actions with a trust floor.
type Account struct {
	Email            string  `json:"email,omitempty"`
	EmailVerified    bool    `json:"email_verified"`
	PhoneVerified    bool    `json:"phone_verified"`
	IdentityVerified bool    `json:"identity_verified"`
	PaymentVerified  bool    `json:"payment_verified"`
	AgeDays          float64 `json:"age_days"`
	Approved         bool    `json:"approved"`
}

// Edge is what your own edge knows about the connection. The sidecar doesn't believe forwarded headers for these,
// because a client can fake them. A field left at its zero value isn't sent.
type Edge struct {
	Country string `json:"country,omitempty"` // such as "NZ"
	ASN     int    `json:"asn,omitempty"`     // the client network's AS number
	Scheme  string `json:"scheme,omitempty"`  // http or https
}

// Check is a request to judge.
type Check struct {
	Method   string
	URL      string // path and query, as received
	Host     string
	ClientIP string
	Headers  [][2]string
	Body     []byte
	BodyCut  bool // Body is only part of the request's body, or none of it
	Action   string
	Target   string
	Keys     map[string]string
	Account  *Account
	Edge     Edge
}

// Decision is the sidecar's verdict on a request.
type Decision struct {
	Reference    string  // names the decision in logs and in Record; empty when there is nothing to record
	Verdict      string  // allow, challenge, hold, or block
	Enforced     bool    // false while the policy only watches
	Stop         bool    // send Answer and don't run the app
	ShouldRecord bool    // report the app's response with Record
	Answer       *Answer // set only when Stop is true
}

// Answer is the response to send for a request that stops.
type Answer struct {
	Status  int         `json:"status"`
	Headers [][2]string `json:"headers"`
	Body    string      `json:"body"`
}

// Record is how the app answered a request.
type Record struct {
	Reference string            `json:"reference"`
	Status    int               `json:"status"`
	Outcome   string            `json:"outcome,omitempty"`
	Keys      map[string]string `json:"keys,omitempty"`
}

// Client talks to the sidecar. It is safe for concurrent use; make one per app.
type Client struct {
	cfg      Config
	checkURL string
	recURL   string
	http     *http.Client
	pending  sync.WaitGroup
	slots    chan struct{}
}

// New checks the settings and returns a client. It doesn't connect.
func New(cfg Config) (*Client, error) {
	if cfg.BaseURL == "" {
		cfg.BaseURL = DefaultBaseURL
	}
	base, err := url.Parse(cfg.BaseURL)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return nil, errors.New("oluso: BaseURL must be an http or https URL, such as " + DefaultBaseURL)
	}
	if cfg.Token == "" {
		cfg.Token = os.Getenv("OLUSO_API_TOKEN")
	}
	if cfg.Timeout < 0 || cfg.MaxBody < 0 {
		return nil, errors.New("oluso: Timeout and MaxBody can't be negative")
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.MaxBody == 0 {
		cfg.MaxBody = DefaultMaxBody
	}
	if cfg.OutcomeHeader == "" {
		cfg.OutcomeHeader = DefaultOutcomeHeader
	}
	if strings.ContainsAny(cfg.OutcomeHeader, " \t\r\n:") {
		return nil, errors.New("oluso: OutcomeHeader isn't a header name")
	}
	cfg.OutcomeHeader = http.CanonicalHeaderKey(cfg.OutcomeHeader)
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{
			// No proxy: requests can carry passwords and cookies, and must go to the sidecar only.
			Transport:     &http.Transport{MaxIdleConnsPerHost: 64, IdleConnTimeout: 90 * time.Second},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	root := strings.TrimRight(cfg.BaseURL, "/")
	return &Client{cfg: cfg, checkURL: root + "/.oluso/api/check", recURL: root + "/.oluso/api/record", http: hc,
		slots: make(chan struct{}, pendingRecords)}, nil
}

// Check asks the sidecar about a request. On an error there is no decision; the caller chooses whether the request
// goes through. Middleware does this for you.
func (c *Client) Check(ctx context.Context, req Check) (*Decision, error) {
	payload := struct {
		Method     string            `json:"method"`
		URL        string            `json:"url"`
		Host       string            `json:"host"`
		ClientIP   string            `json:"client_ip"`
		Headers    [][2]string       `json:"headers"`
		Body       *string           `json:"body,omitempty"`
		BodyBase64 string            `json:"body_base64,omitempty"`
		Action     string            `json:"action,omitempty"`
		Target     string            `json:"target,omitempty"`
		Keys       map[string]string `json:"keys,omitempty"`
		Complete   *bool             `json:"body_complete,omitempty"` // true when absent
		Account    *Account          `json:"account,omitempty"`
		Edge
	}{Method: req.Method, URL: req.URL, Host: req.Host, ClientIP: req.ClientIP, Headers: req.Headers,
		Action: req.Action, Target: req.Target, Keys: req.Keys, Account: req.Account, Edge: req.Edge}
	if payload.Headers == nil {
		payload.Headers = [][2]string{}
	}
	body, cut := req.Body, req.BodyCut
	if len(body) > c.cfg.MaxBody {
		body, cut = body[:c.cfg.MaxBody], true
	}
	if !utf8.Valid(body) {
		payload.BodyBase64 = base64.StdEncoding.EncodeToString(body)
	} else if len(body) > 0 || cut {
		text := string(body)
		payload.Body = &text
	}
	if cut {
		payload.Complete = new(bool)
	}
	status, data, err := c.post(ctx, c.checkURL, payload, c.checkTimeout(req))
	if err != nil {
		return nil, fmt.Errorf("oluso: check failed: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("oluso: check failed: the sidecar answered %d", status)
	}
	var got struct {
		Reference string  `json:"reference"`
		Verdict   string  `json:"verdict"`
		Enforced  bool    `json:"enforced"`
		Stop      *bool   `json:"stop"`
		Record    bool    `json:"record"`
		Answer    *Answer `json:"answer"`
	}
	if json.Unmarshal(data, &got) != nil || got.Stop == nil {
		return nil, errors.New("oluso: check failed: the sidecar's answer isn't a decision")
	}
	if *got.Stop && (got.Answer == nil || got.Answer.Status < 200 || got.Answer.Status > 599) {
		return nil, errors.New("oluso: check failed: the sidecar stopped the request without a valid answer")
	}
	d := &Decision{Reference: got.Reference, Verdict: got.Verdict, Enforced: got.Enforced, Stop: *got.Stop,
		ShouldRecord: got.Record}
	if d.Stop {
		d.Answer = got.Answer
	}
	return d, nil
}

// Record reports how the app answered a request that Check let through.
func (c *Client) Record(ctx context.Context, rec Record) error {
	status, _, err := c.post(ctx, c.recURL, rec, c.cfg.Timeout)
	switch {
	case err != nil:
		return fmt.Errorf("oluso: record failed: %w", err)
	case status == http.StatusNotFound:
		return ErrUnknownReference
	case status < 200 || status > 299:
		return fmt.Errorf("oluso: record failed: the sidecar answered %d", status)
	}
	return nil
}

// checkTimeout is Timeout, or at least challengeTimeout for a POST to the challenge path.
func (c *Client) checkTimeout(req Check) time.Duration {
	path, _, _ := strings.Cut(req.URL, "?")
	if req.Method == http.MethodPost && path == "/.oluso/challenge" {
		return max(c.cfg.Timeout, challengeTimeout)
	}
	return c.cfg.Timeout
}

func (c *Client) post(ctx context.Context, to string, payload any, timeout time.Duration) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	data, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, to, bytes.NewReader(data))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer))
	return res.StatusCode, body, err
}

// background sends a record without holding up the response. When too many are waiting it sends this one in line,
// so a slow sidecar slows the app down instead of filling its memory.
func (c *Client) background(ctx context.Context, rec Record) {
	ctx = context.WithoutCancel(ctx) // the request's context ends with the response
	send := func() {
		if err := c.Record(ctx, rec); err != nil {
			c.failed(err)
		}
	}
	select {
	case c.slots <- struct{}{}:
		c.pending.Add(1)
		go func() {
			defer func() { <-c.slots; c.pending.Done() }()
			send()
		}()
	default:
		send()
	}
}

// Wait returns once every record in the background is sent. Call it after the server's Shutdown.
func (c *Client) Wait() { c.pending.Wait() }

func (c *Client) failed(err error) {
	if c.cfg.OnError != nil {
		c.cfg.OnError(err)
	}
}
