package oluso

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func newClient(t *testing.T, s *fakeSidecar, change func(*Config)) *Client {
	t.Helper()
	cfg := Config{BaseURL: s.URL, Timeout: 2 * time.Second}
	if change != nil {
		change(&cfg)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Wait)
	return c
}

// serve runs the handler behind the middleware on a real server.
func serve(t *testing.T, c *Client, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(c.Middleware(h))
	t.Cleanup(srv.Close)
	return srv
}

func get(t *testing.T, url string) (*http.Response, string) {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	return res, readAll(t, res)
}

func readAll(t *testing.T, res *http.Response) string {
	t.Helper()
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func ok(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "app") }

func TestNewRejectsBadSettings(t *testing.T) {
	for _, cfg := range []Config{{BaseURL: "ftp://host"}, {BaseURL: "127.0.0.1:9180"}, {Timeout: -1}, {MaxBody: -1},
		{OutcomeHeader: "bad name"}} {
		if _, err := New(cfg); err == nil {
			t.Errorf("New(%+v) gave no error", cfg)
		}
	}
	if _, err := New(Config{}); err != nil {
		t.Errorf("New with the defaults: %v", err)
	}
}

func TestCheckSendsTheRequest(t *testing.T) {
	s := newSidecar(t)
	c := newClient(t, s, func(cfg *Config) {
		cfg.Token = "secret"
		cfg.Action = func(*http.Request) string { return "checkout" }
		cfg.Target = func(*http.Request) string { return "ada@example.com" }
		cfg.Keys = func(*http.Request) map[string]string { return map[string]string{"card": "fp_1"} }
		cfg.Account = func(*http.Request) *Account { return &Account{Email: "ada@example.com", EmailVerified: true} }
	})
	var got string
	srv := serve(t, c, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
	})
	req, _ := http.NewRequest("POST", srv.URL+"/a%2Fb?next=%2Fhome", strings.NewReader("user=ada"))
	req.Host = "shop.example.com"
	req.Header.Add("X-Twice", "1")
	req.Header.Add("X-Twice", "2")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, res)
	if got != "user=ada" {
		t.Errorf("the app read %q", got)
	}
	check := s.lastCheck(t)
	want := map[string]any{"method": "POST", "url": "/a%2Fb?next=%2Fhome", "host": "shop.example.com",
		"client_ip": "127.0.0.1", "body": "user=ada", "action": "checkout", "target": "ada@example.com"}
	for k, v := range want {
		if check[k] != v {
			t.Errorf("%s = %v, want %v", k, check[k], v)
		}
	}
	if _, both := check["body_base64"]; both {
		t.Error("sent both body and body_base64")
	}
	if !reflect.DeepEqual(check["keys"], map[string]any{"card": "fp_1"}) {
		t.Errorf("keys = %v", check["keys"])
	}
	account, _ := check["account"].(map[string]any)
	if account["email"] != "ada@example.com" || account["email_verified"] != true {
		t.Errorf("account = %v", check["account"])
	}
	headers := map[string][]string{}
	for _, pair := range check["headers"].([]any) {
		p := pair.([]any)
		headers[p[0].(string)] = append(headers[p[0].(string)], p[1].(string))
	}
	if !reflect.DeepEqual(headers["X-Twice"], []string{"1", "2"}) || headers["Content-Length"] == nil ||
		!reflect.DeepEqual(headers["Host"], []string{"shop.example.com"}) {
		t.Errorf("headers = %v", headers)
	}
	if s.auth[0] != "Bearer secret" {
		t.Errorf("Authorization = %q", s.auth[0])
	}
}

func TestTokenComesFromTheEnvironment(t *testing.T) {
	t.Setenv("OLUSO_API_TOKEN", "from-env")
	s := newSidecar(t)
	get(t, serve(t, newClient(t, s, nil), ok).URL)
	if s.auth[0] != "Bearer from-env" {
		t.Errorf("Authorization = %q", s.auth[0])
	}
}

func TestBinaryBodyGoesAsBase64(t *testing.T) {
	s := newSidecar(t)
	srv := serve(t, newClient(t, s, nil), ok)
	res, err := http.Post(srv.URL, "application/octet-stream", strings.NewReader("\xff\x00"))
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, res)
	check := s.lastCheck(t)
	if check["body_base64"] != base64.StdEncoding.EncodeToString([]byte("\xff\x00")) || check["body"] != nil {
		t.Errorf("check = %v", check)
	}
}

func TestLargeBodyIsCutForTheSidecarAndWholeForTheApp(t *testing.T) {
	s := newSidecar(t)
	c := newClient(t, s, func(cfg *Config) { cfg.MaxBody = 4 })
	var got string
	srv := serve(t, c, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
	})
	res, err := http.Post(srv.URL, "text/plain", strings.NewReader("abcdefgh"))
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, res)
	if got != "abcdefgh" || s.lastCheck(t)["body"] != "abcd" {
		t.Errorf("app got %q, sidecar got %v", got, s.lastCheck(t)["body"])
	}
}

func TestSkipBodyLeavesTheBodyUnread(t *testing.T) {
	s := newSidecar(t)
	c := newClient(t, s, func(cfg *Config) { cfg.SkipBody = func(*http.Request) bool { return true } })
	srv := serve(t, c, func(w http.ResponseWriter, r *http.Request) { io.Copy(w, r.Body) })
	res, err := http.Post(srv.URL, "text/plain", strings.NewReader("stream"))
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, res); got != "stream" {
		t.Errorf("app got %q", got)
	}
	if body := s.lastCheck(t)["body"]; body != "" {
		t.Errorf("the sidecar got %v", body)
	}
}

// brokenBody gives its error once, so a middleware that swallows it leaves the app with a body that looks complete.
type brokenBody struct{ reads int }

func (b *brokenBody) Read(p []byte) (int, error) {
	b.reads++
	switch b.reads {
	case 1:
		return copy(p, "part"), nil
	case 2:
		return 0, io.ErrUnexpectedEOF
	}
	return 0, io.EOF
}
func (b *brokenBody) Close() error { return nil }

func TestAppSeesTheReadErrorOfABrokenBody(t *testing.T) {
	s := newSidecar(t)
	var got []byte
	var err error
	h := newClient(t, s, nil).Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, err = io.ReadAll(r.Body)
	}))
	r := httptest.NewRequest("POST", "/", nil)
	r.Body, r.ContentLength = &brokenBody{}, 100
	h.ServeHTTP(httptest.NewRecorder(), r)
	if string(got) != "part" || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("app read %q, %v", got, err)
	}
}

func TestStopRelaysTheAnswer(t *testing.T) {
	s := newSidecar(t)
	s.answer = `{"reference":"ol_2","verdict":"challenge","enforced":true,"stop":true,"record":true,"answer":` +
		`{"status":429,"headers":[["Content-Type","application/json"],["Set-Cookie","a=1"],["Set-Cookie","b=2"],` +
		`["Content-Length","999"]],"body":"{\"error\":\"Challenge\"}"}}`
	srv := serve(t, newClient(t, s, nil), func(http.ResponseWriter, *http.Request) { t.Error("the app ran") })
	res, body := get(t, srv.URL)
	if res.StatusCode != 429 || body != `{"error":"Challenge"}` || res.Header.Get("Content-Type") != "application/json" ||
		!reflect.DeepEqual(res.Header.Values("Set-Cookie"), []string{"a=1", "b=2"}) {
		t.Errorf("got %d %v %q", res.StatusCode, res.Header, body)
	}
	s.noRecord(t)
}

func TestAChallengePageKeepsItsContentSecurityPolicy(t *testing.T) {
	policy := "default-src 'none'; script-src 'nonce-a' https://challenges.cloudflare.com"
	s := newSidecar(t)
	s.answer = `{"stop":true,"verdict":"challenge","answer":{"status":429,"headers":[["Content-Type","text/html"],` +
		`["Content-Security-Policy","` + policy + `"]],"body":"<!DOCTYPE html>"}}`
	srv := serve(t, newClient(t, s, nil), func(http.ResponseWriter, *http.Request) { t.Error("the app ran") })
	res, body := get(t, srv.URL)
	if res.StatusCode != 429 || res.Header.Get("Content-Security-Policy") != policy || body != "<!DOCTYPE html>" {
		t.Errorf("got %d %v %q", res.StatusCode, res.Header, body)
	}
}

// The sidecar may ask a challenge provider about an answer, which takes longer than a check.
func TestAnAnswerToAChallengeGetsLonger(t *testing.T) {
	s := newSidecar(t)
	s.delay = 200 * time.Millisecond
	c := newClient(t, s, func(cfg *Config) { cfg.Timeout = 30 * time.Millisecond })
	for _, tc := range []struct {
		method, url string
		waits       bool
	}{{"POST", "/.oluso/challenge", true}, {"POST", "/.oluso/challenge?x=1", true}, {"GET", "/.oluso/challenge", false},
		{"POST", "/.oluso/challenges", false}, {"POST", "/", false}} {
		_, err := c.Check(context.Background(), Check{Method: tc.method, URL: tc.url, ClientIP: "203.0.113.7"})
		if (err == nil) != tc.waits {
			t.Errorf("%s %s: err = %v", tc.method, tc.url, err)
		}
	}
}

func TestRecordsStatusOutcomeAndKeys(t *testing.T) {
	s := newSidecar(t)
	srv := serve(t, newClient(t, s, nil), func(w http.ResponseWriter, r *http.Request) {
		d, found := FromContext(r.Context())
		if !found || d.Reference != "ol_1" || d.Verdict != "allow" || !d.Enforced {
			t.Errorf("decision = %+v, %v", d, found)
		}
		SetOutcome(r.Context(), "card_declined")
		SetKey(r.Context(), "card", "fp_9")
		w.WriteHeader(402)
	})
	get(t, srv.URL)
	want := map[string]any{"reference": "ol_1", "status": 402.0, "outcome": "card_declined",
		"keys": map[string]any{"card": "fp_9"}}
	if got := s.lastRecord(t); !reflect.DeepEqual(got, want) {
		t.Errorf("record = %v, want %v", got, want)
	}
}

func TestOutcomeHeaderIsReadAndRemoved(t *testing.T) {
	handlers := map[string]http.HandlerFunc{
		"write": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Oluso-Outcome", " Failure ")
			io.WriteString(w, "wrong password")
		},
		"no write": func(w http.ResponseWriter, r *http.Request) { w.Header().Set("X-Oluso-Outcome", "failure") },
		"flush": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Oluso-Outcome", "failure")
			w.(http.Flusher).Flush()
		},
		"controller flush": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Oluso-Outcome", "failure")
			if err := http.NewResponseController(w).Flush(); err != nil {
				t.Error(err)
			}
		},
		"copy": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Oluso-Outcome", "failure")
			io.Copy(w, strings.NewReader("body"))
		},
	}
	for name, h := range handlers {
		t.Run(name, func(t *testing.T) {
			s := newSidecar(t)
			res, _ := get(t, serve(t, newClient(t, s, nil), h).URL)
			if v, there := res.Header["X-Oluso-Outcome"]; there {
				t.Errorf("the header left: %v", v)
			}
			if got := s.lastRecord(t); got["outcome"] != "failure" || got["status"] != 200.0 {
				t.Errorf("record = %v", got)
			}
		})
	}
}

func TestOutcomeWithoutAppInput(t *testing.T) {
	s := newSidecar(t)
	get(t, serve(t, newClient(t, s, nil), http.NotFound).URL)
	if got := s.lastRecord(t); !reflect.DeepEqual(got, map[string]any{"reference": "ol_1", "status": 404.0}) {
		t.Errorf("record = %v", got)
	}
}

func TestEarlyHintsAreNotTheStatus(t *testing.T) {
	s := newSidecar(t)
	get(t, serve(t, newClient(t, s, nil), func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusEarlyHints)
		w.WriteHeader(201)
		w.WriteHeader(500)
	}).URL)
	if got := s.lastRecord(t); got["status"] != 201.0 {
		t.Errorf("record = %v", got)
	}
}

func TestPanicIsRecordedAsAFailureAndGoesOn(t *testing.T) {
	s := newSidecar(t)
	h := newClient(t, s, nil).Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("app") }))
	func() {
		defer func() {
			if recover() != "app" {
				t.Error("the panic didn't reach the server")
			}
		}()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	}()
	if got := s.lastRecord(t); got["status"] != 500.0 {
		t.Errorf("record = %v", got)
	}
}

func TestNoRecordWhenTheSidecarSaysSo(t *testing.T) {
	for _, answer := range []string{
		`{"reference":"ol_1","verdict":"allow","enforced":true,"stop":false,"record":false}`,
		`{"reference":null,"verdict":"allow","enforced":true,"stop":false,"record":true}`,
	} {
		s := newSidecar(t)
		s.answer = answer
		if _, body := get(t, serve(t, newClient(t, s, nil), ok).URL); body != "app" {
			t.Errorf("body = %q", body)
		}
		s.noRecord(t)
	}
}

func TestRecordDoesNotDelayTheResponse(t *testing.T) {
	s := newSidecar(t)
	s.recDelay = 700 * time.Millisecond
	srv := serve(t, newClient(t, s, nil), ok)
	start := time.Now()
	get(t, srv.URL)
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Errorf("the response took %v", took)
	}
	s.lastRecord(t)
}

func TestWaitWaitsForRecords(t *testing.T) {
	s := newSidecar(t)
	s.recDelay = 100 * time.Millisecond
	c := newClient(t, s, nil)
	get(t, serve(t, c, ok).URL)
	c.Wait()
	select {
	case <-s.records:
	default:
		t.Error("Wait returned before the record was sent")
	}
}

func TestFailures(t *testing.T) {
	cases := map[string]func(*fakeSidecar, *Config){
		"refused":   func(s *fakeSidecar, _ *Config) { s.Close() },
		"timeout":   func(s *fakeSidecar, c *Config) { s.delay = 300 * time.Millisecond; c.Timeout = 30 * time.Millisecond },
		"status":    func(s *fakeSidecar, _ *Config) { s.status = 401 },
		"redirect":  func(s *fakeSidecar, _ *Config) { s.status = 302 },
		"not JSON":  func(s *fakeSidecar, _ *Config) { s.answer = "<html>" },
		"no stop":   func(s *fakeSidecar, _ *Config) { s.answer = `{}` },
		"no answer": func(s *fakeSidecar, _ *Config) { s.answer = `{"stop":true,"verdict":"block"}` },
		"bad status": func(s *fakeSidecar, _ *Config) {
			s.answer = `{"stop":true,"verdict":"block","answer":{"status":7,"headers":[],"body":""}}`
		},
	}
	for name, change := range cases {
		for _, closed := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				s := newSidecar(t)
				var logged []string
				c := newClient(t, s, func(cfg *Config) {
					change(s, cfg)
					cfg.FailClosed = closed
					cfg.OnError = func(err error) { logged = append(logged, err.Error()) }
				})
				srv := serve(t, c, func(w http.ResponseWriter, r *http.Request) {
					if _, found := FromContext(r.Context()); found {
						t.Error("a failed check gave a decision")
					}
					SetOutcome(r.Context(), "failure") // harmless without a decision
					w.Header().Set("X-Oluso-Outcome", "failure")
					io.WriteString(w, "app")
				})
				res, body := get(t, srv.URL+"/private?token=hidden")
				if closed && (res.StatusCode != 503 || body != `{"error":"Unavailable"}`) {
					t.Errorf("fail closed: %d %q", res.StatusCode, body)
				}
				if !closed && (res.StatusCode != 200 || body != "app" || res.Header.Get("X-Oluso-Outcome") != "") {
					t.Errorf("fail open: %d %q %v", res.StatusCode, body, res.Header)
				}
				if len(logged) != 1 || strings.Contains(logged[0], "hidden") {
					t.Errorf("logged %q", logged)
				}
			})
		}
	}
}

func TestRecordOfAnUnknownReferenceIsAnError(t *testing.T) {
	s := newSidecar(t)
	s.recCode = 404
	err := newClient(t, s, nil).Record(context.Background(), Record{Reference: "ol_gone", Status: 200})
	if !errors.Is(err, ErrUnknownReference) {
		t.Errorf("err = %v", err)
	}
}

func TestSettersOutsideTheMiddlewareDoNothing(t *testing.T) {
	SetOutcome(context.Background(), "failure")
	SetKey(context.Background(), "card", "x")
	if _, found := FromContext(context.Background()); found {
		t.Error("found a decision in an empty context")
	}
}

func TestHijackStillWorks(t *testing.T) {
	s := newSidecar(t)
	srv := serve(t, newClient(t, s, nil), func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\nhi")
		rw.Flush()
	})
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\n")
	line, _ := bufio.NewReader(conn).ReadString('\n')
	if !strings.Contains(line, "101") {
		t.Errorf("got %q", line)
	}
	if got := s.lastRecord(t); got["status"] != 101.0 {
		t.Errorf("record = %v", got)
	}
}

type plainWriter struct{ h http.Header }

func (p plainWriter) Header() http.Header         { return p.h }
func (p plainWriter) Write(b []byte) (int, error) { return len(b), nil }
func (p plainWriter) WriteHeader(int)             {}

func TestWrapperOffersOnlyWhatTheServerDoes(t *testing.T) {
	s := newSidecar(t)
	h := newClient(t, s, nil).Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, is := w.(http.Flusher); is {
			t.Error("claims to flush")
		}
		if _, is := w.(http.Hijacker); is {
			t.Error("claims to hijack")
		}
		if err := http.NewResponseController(w).Flush(); !errors.Is(err, http.ErrNotSupported) {
			t.Errorf("Flush = %v", err)
		}
	}))
	h.ServeHTTP(plainWriter{http.Header{}}, httptest.NewRequest("GET", "/", nil))
}

func TestHTTP2(t *testing.T) {
	s := newSidecar(t)
	srv := httptest.NewUnstartedServer(newClient(t, s, nil).Middleware(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if _, is := w.(http.Hijacker); is {
				t.Error("claims to hijack an HTTP/2 stream")
			}
			w.(http.Flusher).Flush()
			io.WriteString(w, r.Proto)
		})))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	res, err := srv.Client().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if body := readAll(t, res); body != "HTTP/2.0" {
		t.Errorf("body = %q", body)
	}
	s.lastRecord(t)
}

func TestTrustedProxies(t *testing.T) {
	pick, err := TrustedProxies("X-Forwarded-For", "10.0.0.0/8", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		peer    string
		headers []string
		want    string
	}{
		{"198.51.100.4:1", []string{"203.0.113.7"}, "198.51.100.4"}, // an untrusted peer can't name the client
		{"10.1.1.1:1", []string{"203.0.113.7"}, "203.0.113.7"},
		{"10.1.1.1:1", []string{"6.6.6.6, 203.0.113.7, 10.2.2.2"}, "203.0.113.7"},
		{"10.1.1.1:1", []string{"6.6.6.6", "203.0.113.7"}, "203.0.113.7"},
		{"10.1.1.1:1", nil, "10.1.1.1"},
		{"10.1.1.1:1", []string{"203.0.113.7, junk"}, "10.1.1.1"},
		{"10.1.1.1:1", []string{"10.3.3.3"}, "10.1.1.1"},
		{"[::ffff:192.0.2.1]:1", []string{"2001:db8::1"}, "2001:db8::1"},
		{"@", []string{"203.0.113.7"}, ""},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr, r.Header["X-Forwarded-For"] = c.peer, c.headers
		if got := pick(r); got != c.want {
			t.Errorf("%s %v: got %q, want %q", c.peer, c.headers, got, c.want)
		}
	}
	if _, err := TrustedProxies("X-Forwarded-For", "nonsense"); err == nil {
		t.Error("a bad network gave no error")
	}
}

func TestURLKeepsOnlyThePathAndQuery(t *testing.T) {
	for in, want := range map[string]string{"/a//b?x=%20": "/a//b?x=%20", "http://h.example/p?q": "/p?q",
		"http://h.example": "/", "*": "*"} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RequestURI = in
		if got := requestURL(r); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestEdgeFieldsAreSentOnlyWhenTheHookReturnsThem(t *testing.T) {
	cases := map[string]struct {
		hook func(*http.Request) Edge
		want map[string]any
	}{
		"no hook": {nil, map[string]any{}},
		"empty":   {func(*http.Request) Edge { return Edge{} }, map[string]any{}},
		"some":    {func(*http.Request) Edge { return Edge{Scheme: "https"} }, map[string]any{"scheme": "https"}},
		"all": {func(*http.Request) Edge { return Edge{Country: "NZ", ASN: 64500, Scheme: "https"} },
			map[string]any{"country": "NZ", "asn": 64500.0, "scheme": "https"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s := newSidecar(t)
			get(t, serve(t, newClient(t, s, func(cfg *Config) { cfg.Edge = c.hook }), ok).URL)
			got := map[string]any{}
			for _, field := range []string{"country", "asn", "scheme"} {
				if v, sent := s.lastCheck(t)[field]; sent {
					got[field] = v
				}
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("sent %v, want %v", got, c.want)
			}
		})
	}
}

func TestBodyCompleteIsFalseWhenPartOfTheBodyIsMissing(t *testing.T) {
	chunked := func(s string) io.Reader { return io.MultiReader(strings.NewReader(s)) } // hides the length
	cases := map[string]struct {
		body io.Reader
		skip bool
		want any // body as the sidecar sees it
		cut  bool
	}{
		"no body":          {nil, false, nil, false},
		"at the limit":     {strings.NewReader("abcd"), false, "abcd", false},
		"over the limit":   {strings.NewReader("abcde"), false, "abcd", true},
		"chunked, at":      {chunked("abcd"), false, "abcd", false},
		"chunked, over":    {chunked("abcde"), false, "abcd", true},
		"skipped":          {strings.NewReader("abcd"), true, "", true},
		"skipped, no body": {nil, true, nil, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s := newSidecar(t)
			client := newClient(t, s, func(cfg *Config) {
				cfg.MaxBody = 4
				cfg.SkipBody = func(*http.Request) bool { return c.skip }
			})
			srv := serve(t, client, func(w http.ResponseWriter, r *http.Request) { io.Copy(w, r.Body) })
			res, err := http.Post(srv.URL, "text/plain", c.body)
			if err != nil {
				t.Fatal(err)
			}
			if got := readAll(t, res); c.body != nil && !strings.HasPrefix(got, "abcd") || (name == "chunked, over" && got != "abcde") {
				t.Errorf("the app read %q", got)
			}
			check := s.lastCheck(t)
			complete, sent := check["body_complete"]
			if check["body"] != c.want || sent != c.cut || (sent && complete != false) {
				t.Errorf("body = %v, body_complete = %v (sent %v)", check["body"], complete, sent)
			}
		})
	}
}

func TestABrokenBodyIsNotComplete(t *testing.T) {
	s := newSidecar(t)
	r := httptest.NewRequest("POST", "/", nil)
	r.Body, r.ContentLength = &brokenBody{}, 100
	newClient(t, s, nil).Middleware(http.HandlerFunc(ok)).ServeHTTP(httptest.NewRecorder(), r)
	if check := s.lastCheck(t); check["body"] != "part" || check["body_complete"] != false {
		t.Errorf("check = %v", check)
	}
}
