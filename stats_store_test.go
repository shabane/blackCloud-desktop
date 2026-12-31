package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestStatsStoreRecordPersistAndReopen(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "blackcloud", "stats.db")
	store, err := OpenStatsStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStatsStore failed: %v", err)
	}

	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(dbPath); err != nil {
			t.Fatalf("stat stats.db: %v", err)
		} else if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected stats.db perm 0600, got %04o", perm)
		}
		if di, err := os.Stat(filepath.Dir(dbPath)); err != nil {
			t.Fatalf("stat stats dir: %v", err)
		} else if perm := di.Mode().Perm(); perm != 0o700 {
			t.Fatalf("expected stats dir perm 0700, got %04o", perm)
		}
	}

	store.Record(QueryLogEntry{
		Timestamp: "12:00:01",
		Domain:    "youtube.com",
		QType:     "A",
		Protocol:  "udp",
		RCode:     "NOERROR",
		Answers:   []string{"142.250.190.46"},
		BytesIn:   40,
		BytesOut:  72,
		LatencyMs: 25,
		Status:    "ok",
	}, false)

	store.Record(QueryLogEntry{
		Timestamp: "12:00:02",
		Domain:    "youtube.com",
		QType:     "AAAA",
		Protocol:  "tcp",
		RCode:     "NOERROR",
		Answers:   []string{"2607:f8b0:4005:80b::200e"},
		BytesIn:   44,
		BytesOut:  88,
		LatencyMs: 18,
		Status:    "ok",
	}, false)

	store.Record(QueryLogEntry{
		Timestamp: "12:00:03",
		Domain:    "broken.example",
		QType:     "A",
		Protocol:  "udp",
		RCode:     "ERROR",
		Answers:   nil,
		BytesIn:   36,
		BytesOut:  0,
		LatencyMs: 99,
		Status:    "error",
	}, true)

	store.Flush()

	if err := store.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	// Re-open to simulate app restart.
	reopened, err := OpenStatsStore(dbPath)
	if err != nil {
		t.Fatalf("reopen OpenStatsStore failed: %v", err)
	}
	defer reopened.Close()

	totals := reopened.Totals()
	if totals.QueriesTotal != 3 || totals.QueriesFailed != 1 {
		t.Fatalf("unexpected totals: %+v", totals)
	}
	if totals.BytesSent != 120 || totals.BytesReceived != 160 {
		t.Fatalf("unexpected byte totals: %+v", totals)
	}
	if totals.LastLatencyMs != 18 {
		t.Fatalf("expected LastLatencyMs=18 (last successful query), got %d", totals.LastLatencyMs)
	}

	logs := reopened.QueryLog(10)
	if len(logs) != 3 {
		t.Fatalf("expected 3 query logs, got %d", len(logs))
	}
	// Newest first.
	if logs[0].Domain != "broken.example" || logs[0].Status != "error" {
		t.Fatalf("unexpected newest log entry: %+v", logs[0])
	}
	if logs[2].Domain != "youtube.com" || len(logs[2].Answers) != 1 || logs[2].Answers[0] != "142.250.190.46" {
		t.Fatalf("unexpected oldest log entry: %+v", logs[2])
	}

	top := reopened.TopDomains(10)
	if len(top) != 2 {
		t.Fatalf("expected 2 top domains, got %d", len(top))
	}
	if top[0].Domain != "youtube.com" || top[0].Queries != 2 || top[0].BytesTotal != 244 || top[0].LastIP != "2607:f8b0:4005:80b::200e" {
		t.Fatalf("unexpected top[0]: %+v", top[0])
	}
	if top[1].Domain != "broken.example" || top[1].Queries != 1 {
		t.Fatalf("unexpected top[1]: %+v", top[1])
	}
}

func TestStatsStoreClear(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "stats.db")
	store, err := OpenStatsStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStatsStore: %v", err)
	}
	defer store.Close()

	store.Record(QueryLogEntry{
		Timestamp: "12:00:01",
		Domain:    "openai.com",
		QType:     "A",
		Protocol:  "doh",
		RCode:     "NOERROR",
		Answers:   []string{"1.2.3.4"},
		BytesIn:   30,
		BytesOut:  60,
		LatencyMs: 12,
		Status:    "ok",
	}, false)

	if err := store.Clear(); err != nil {
		t.Fatalf("Clear failed: %v", err)
	}

	totals := store.Totals()
	if totals != (StatsTotals{}) {
		t.Fatalf("expected zeroed totals after Clear, got %+v", totals)
	}
	if logs := store.QueryLog(10); len(logs) != 0 {
		t.Fatalf("expected 0 query logs after Clear, got %d", len(logs))
	}
	if top := store.TopDomains(10); len(top) != 0 {
		t.Fatalf("expected 0 top domains after Clear, got %d", len(top))
	}
}

func TestStatsStorePruning(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "stats.db")
	store, err := OpenStatsStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStatsStore: %v", err)
	}
	defer store.Close()

	// Configure small thresholds so we can deterministically verify both age and row-count pruning.
	store.Flush()
	store.pruneEvery = 10
	store.maxAge = 30 * 24 * time.Hour
	store.maxRows = 5

	now := time.Now().Unix()
	oldTs := now - int64((31 * 24 * time.Hour).Seconds())

	// Write 3 expired entries (>30 days old) and 7 fresh entries = 10 writes (triggers auto-prune).
	for i := 0; i < 3; i++ {
		store.recordAt(QueryLogEntry{
			Timestamp: "00:00:00",
			Domain:    fmt.Sprintf("old-%d.example", i),
			QType:     "A",
			Protocol:  "udp",
			RCode:     "NOERROR",
			Answers:   []string{"192.0.2.1"},
			BytesIn:   20,
			BytesOut:  40,
			LatencyMs: 5,
			Status:    "ok",
		}, false, oldTs)
	}
	for i := 0; i < 7; i++ {
		store.recordAt(QueryLogEntry{
			Timestamp: "12:00:00",
			Domain:    fmt.Sprintf("fresh-%d.example", i),
			QType:     "A",
			Protocol:  "udp",
			RCode:     "NOERROR",
			Answers:   []string{"192.0.2.2"},
			BytesIn:   20,
			BytesOut:  40,
			LatencyMs: 5,
			Status:    "ok",
		}, false, now+int64(i))
	}
	store.Flush()

	logs := store.QueryLog(50)
	if len(logs) != 5 {
		t.Fatalf("expected pruning to retain 5 most recent rows, got %d", len(logs))
	}
	// Newest should be fresh-6.example, oldest retained should be fresh-2.example.
	if logs[0].Domain != "fresh-6.example" || logs[4].Domain != "fresh-2.example" {
		t.Fatalf("unexpected retained log range: newest=%s oldest=%s", logs[0].Domain, logs[4].Domain)
	}
}
