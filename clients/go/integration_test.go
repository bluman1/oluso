package oluso

import (
	"context"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"
)

// TestRealSidecar runs against a running sidecar: OLUSO_SIDECAR_URL=http://127.0.0.1:9180 go test -run RealSidecar .
// OLUSO_API_TOKEN holds its token when it has one.
func TestRealSidecar(t *testing.T) {
	base := os.Getenv("OLUSO_SIDECAR_URL")
	if base == "" {
		t.Skip("OLUSO_SIDECAR_URL is not set")
	}
	c, err := New(Config{BaseURL: base, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	d, err := c.Check(ctx, Check{Method: "GET", URL: "/", Host: "shop.example.com", ClientIP: "203.0.113.7",
		Headers: [][2]string{{"Host", "shop.example.com"}, {"User-Agent", "integration-test"}}})
	if err != nil {
		t.Fatal(err)
	}
	switch d.Verdict {
	case "allow", "challenge", "hold", "block":
	default:
		t.Errorf("verdict = %q", d.Verdict)
	}
	if d.Stop != (d.Answer != nil) {
		t.Errorf("stop = %v with answer %v", d.Stop, d.Answer)
	}
	if d.ShouldRecord && d.Reference != "" {
		if err := c.Record(ctx, Record{Reference: d.Reference, Status: http.StatusOK}); err != nil {
			t.Errorf("record: %v", err)
		}
	}
	if err := c.Record(ctx, Record{Reference: "ol_unknown", Status: 200}); !errors.Is(err, ErrUnknownReference) {
		t.Errorf("record of an unknown reference: %v", err)
	}
}
