package resolver

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ahardkore/adblockerpro/internal/dnsmsg"
)

type stubUpstream struct {
	name    string
	calls   atomic.Int32
	fail    bool
	replyID bool
}

func (s *stubUpstream) Name() string { return s.name }

func (s *stubUpstream) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	s.calls.Add(1)
	if s.fail {
		return nil, errors.New("upstream failed")
	}
	out := append([]byte(nil), query...)
	return out, nil
}

func TestPoolFailoverAndCooldown(t *testing.T) {
	bad := &stubUpstream{name: "bad", fail: true}
	good := &stubUpstream{name: "good"}
	p := NewPool(bad, good)

	q, err := dnsmsg.BuildQuery("example.com", dnsmsg.TypeA, 42)
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 4; i++ {
		_, name, err := p.Exchange(context.Background(), q)
		if err != nil {
			t.Fatalf("Exchange %d unexpected err: %v", i, err)
		}
		if name != "good" {
			t.Fatalf("Exchange %d got upstream %q, want good", i, name)
		}
	}

	// After 3 failures bad enters cooldown, so the 4th query should skip it.
	if got := bad.calls.Load(); got != 3 {
		t.Fatalf("bad.calls = %d, want 3", got)
	}
	status := p.Status()
	if status[0].Healthy {
		t.Fatal("expected bad upstream to be marked unhealthy")
	}
	if !status[1].Healthy {
		t.Fatal("expected good upstream to be healthy")
	}
}

func TestPoolNoUpstreams(t *testing.T) {
	p := NewPool()
	if _, _, err := p.Exchange(context.Background(), nil); err == nil {
		t.Fatal("expected error when no upstreams are configured")
	}
}

func TestDoHUpstreamRewritesID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read err", http.StatusBadRequest)
			return
		}
		if id := dnsmsg.ID(body); id != 0 {
			t.Errorf("DoH request ID = %d, want 0", id)
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	u := NewDoHUpstream(srv.URL, 5*time.Second)
	q, err := dnsmsg.BuildQuery("example.com", dnsmsg.TypeA, 1234)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := u.Exchange(context.Background(), q)
	if err != nil {
		t.Fatalf("DoH Exchange err: %v", err)
	}
	if id := dnsmsg.ID(resp); id != 1234 {
		t.Fatalf("DoH response ID = %d, want 1234", id)
	}
}
