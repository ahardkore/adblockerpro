package blocklist

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestUpdaterLoadFromCache(t *testing.T) {
	dir := t.TempDir()
	eng := New(true)
	u := NewUpdater(eng, dir, testLogger())

	blockURL := "https://example.test/block.txt"
	allowURL := "https://example.test/allow.txt"
	u.AddSource("block", blockURL)
	u.AddSourceKind("allow", allowURL, "allow")

	if err := os.WriteFile(filepath.Join(dir, SourceID(blockURL)+".list"), []byte("ads.example\ntrack.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, SourceID(allowURL)+".list"), []byte("track.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if n := u.LoadFromCache(); n != 2 {
		t.Fatalf("LoadFromCache() = %d, want 2", n)
	}
	if !eng.Check("ads.example", "").Blocked {
		t.Fatal("expected ads.example to be blocked")
	}
	if eng.Check("track.example", "").Blocked {
		t.Fatal("expected track.example to be allowed by allowlist")
	}
}

func TestUpdaterUpdateAllFallbackToCache(t *testing.T) {
	dir := t.TempDir()
	eng := New(true)
	u := NewUpdater(eng, dir, testLogger())

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	s := u.AddSource("failing", srv.URL)
	if err := os.WriteFile(filepath.Join(dir, s.ID+".list"), []byte("cached.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	n, err := u.UpdateAll(context.Background())
	if err != nil {
		t.Fatalf("UpdateAll() unexpected err: %v", err)
	}
	if n != 1 {
		t.Fatalf("UpdateAll() = %d, want 1", n)
	}
	if !eng.Check("cached.example", "").Blocked {
		t.Fatal("expected cached.example to remain blocked on fetch failure")
	}
	sources := u.Sources()
	if sources[0].LastError == "" {
		t.Fatal("expected LastError to be populated on failed fetch")
	}
}

func TestUpdaterUpdateAllPreservesToggle(t *testing.T) {
	dir := t.TempDir()
	eng := New(true)
	u := NewUpdater(eng, dir, testLogger())

	started := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		_, _ = w.Write([]byte("slow.example\n"))
	}))
	defer srv.Close()

	s := u.AddSource("slow", srv.URL)

	done := make(chan error, 1)
	go func() {
		_, err := u.UpdateAll(context.Background())
		done <- err
	}()

	<-started
	if !u.ToggleSource(s.ID, false) {
		t.Fatal("ToggleSource returned false")
	}
	close(release)

	if err := <-done; err != nil {
		t.Fatalf("UpdateAll() unexpected err: %v", err)
	}
	sources := u.Sources()
	if sources[0].Enabled {
		t.Fatal("expected Enabled=false to be preserved after UpdateAll finished")
	}
	if sources[0].Domains != 1 {
		t.Fatalf("expected Domains=1 to be updated, got %d", sources[0].Domains)
	}
}

func TestUpdaterCacheFresh(t *testing.T) {
	u := NewUpdater(New(true), t.TempDir(), testLogger())
	if u.cacheFresh(time.Hour) {
		t.Fatal("empty source list should not be considered fresh")
	}

	u.SetSources([]Source{
		{ID: "a", Enabled: true, LastUpdated: time.Now().Add(-10 * time.Minute)},
	})
	if !u.cacheFresh(time.Hour) {
		t.Fatal("recently updated source should be fresh")
	}

	u.SetSources([]Source{
		{ID: "a", Enabled: true, LastUpdated: time.Now().Add(-2 * time.Hour)},
	})
	if u.cacheFresh(time.Hour) {
		t.Fatal("stale source should not be fresh")
	}
}
