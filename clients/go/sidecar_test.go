package oluso

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// fakeSidecar implements the two API endpoints and remembers what it was sent.
type fakeSidecar struct {
	*httptest.Server
	mu       sync.Mutex
	checks   []map[string]any
	auth     []string
	records  chan map[string]any
	answer   string // the body of a check response
	status   int    // the status of a check response
	delay    time.Duration
	recDelay time.Duration
	recCode  int
}

const allowed = `{"reference":"ol_1","verdict":"allow","enforced":true,"stop":false,"record":true}`

func newSidecar(t *testing.T) *fakeSidecar {
	t.Helper()
	s := &fakeSidecar{records: make(chan map[string]any, 2000), answer: allowed, status: 200, recCode: 204}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /.oluso/api/check", func(w http.ResponseWriter, r *http.Request) {
		data := decodeBody(t, r)
		s.mu.Lock()
		s.checks = append(s.checks, data)
		s.auth = append(s.auth, r.Header.Get("Authorization"))
		answer, status, delay := s.answer, s.status, s.delay
		s.mu.Unlock()
		time.Sleep(delay)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, answer)
	})
	mux.HandleFunc("POST /.oluso/api/record", func(w http.ResponseWriter, r *http.Request) {
		data := decodeBody(t, r)
		time.Sleep(s.recDelay)
		s.records <- data
		w.WriteHeader(s.recCode)
	})
	s.Server = httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

func decodeBody(t *testing.T, r *http.Request) map[string]any {
	var data map[string]any
	if err := json.NewDecoder(r.Body).Decode(&data); err != nil {
		t.Errorf("the sidecar got a body that isn't JSON: %v", err)
	}
	return data
}

func (s *fakeSidecar) lastCheck(t *testing.T) map[string]any {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.checks) == 0 {
		t.Fatal("the sidecar got no check")
	}
	return s.checks[len(s.checks)-1]
}

func (s *fakeSidecar) lastRecord(t *testing.T) map[string]any {
	t.Helper()
	select {
	case r := <-s.records:
		return r
	case <-time.After(3 * time.Second):
		t.Fatal("the sidecar got no record")
		return nil
	}
}

func (s *fakeSidecar) noRecord(t *testing.T) {
	t.Helper()
	select {
	case r := <-s.records:
		t.Fatalf("unexpected record %v", r)
	case <-time.After(100 * time.Millisecond):
	}
}
