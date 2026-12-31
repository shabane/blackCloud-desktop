package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

const (
	defaultStatsPruneEvery = 100
	defaultStatsMaxAge     = 30 * 24 * time.Hour
	defaultStatsMaxRows    = 10000
	defaultStatsQueueSize  = 1024
)

// StatsTotals holds cumulative persisted DNS traffic counters.
type StatsTotals struct {
	QueriesTotal  int64 `json:"queries_total"`
	QueriesFailed int64 `json:"queries_failed"`
	BytesSent     int64 `json:"bytes_sent"`
	BytesReceived int64 `json:"bytes_received"`
	LastLatencyMs int64 `json:"last_latency_ms"`
}

type statsWriteOp struct {
	entry  QueryLogEntry
	failed bool
	tsUnix int64
	flush  chan struct{}
	clear  chan error
}

// StatsStore persists DNS query logs, per-domain aggregates, and cumulative totals in SQLite.
type StatsStore struct {
	db     *sql.DB
	dbPath string

	mu     sync.RWMutex
	closed bool
	opCh   chan statsWriteOp
	doneCh chan struct{}

	dbMu sync.RWMutex

	writeCount int
	pruneEvery int
	maxAge     time.Duration
	maxRows    int
}

// DefaultStatsDBPath returns os.UserConfigDir()/blackcloud/stats.db.
func DefaultStatsDBPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config dir: %w", err)
	}
	return filepath.Join(dir, "blackcloud", "stats.db"), nil
}

// OpenStatsStore opens (or initializes) a SQLite-backed StatsStore at dbPath.
func OpenStatsStore(dbPath string) (*StatsStore, error) {
	trimmed := strings.TrimSpace(dbPath)
	if trimmed == "" {
		return nil, errors.New("stats DB path is empty")
	}

	dir := filepath.Dir(trimmed)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create stats directory: %w", err)
	}
	_ = os.Chmod(dir, 0o700)

	db, err := sql.Open("sqlite", trimmed)
	if err != nil {
		return nil, fmt.Errorf("open sqlite stats db: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA busy_timeout=5000;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("configure sqlite (%s): %w", p, err)
		}
	}

	schema := `
CREATE TABLE IF NOT EXISTS query_logs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ts_unix INTEGER NOT NULL,
	timestamp TEXT NOT NULL,
	domain TEXT NOT NULL,
	qtype TEXT NOT NULL,
	protocol TEXT NOT NULL,
	rcode TEXT NOT NULL,
	answers_json TEXT NOT NULL,
	bytes_in INTEGER NOT NULL,
	bytes_out INTEGER NOT NULL,
	latency_ms INTEGER NOT NULL,
	status TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_query_logs_ts_unix ON query_logs(ts_unix);

CREATE TABLE IF NOT EXISTS domain_stats (
	domain TEXT PRIMARY KEY,
	queries INTEGER NOT NULL,
	bytes_in INTEGER NOT NULL,
	bytes_out INTEGER NOT NULL,
	bytes_total INTEGER NOT NULL,
	last_ip TEXT NOT NULL,
	last_latency_ms INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS totals (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	queries_total INTEGER NOT NULL,
	queries_failed INTEGER NOT NULL,
	bytes_sent INTEGER NOT NULL,
	bytes_received INTEGER NOT NULL,
	last_latency_ms INTEGER NOT NULL
);
INSERT OR IGNORE INTO totals (id, queries_total, queries_failed, bytes_sent, bytes_received, last_latency_ms)
VALUES (1, 0, 0, 0, 0, 0);
`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("initialize stats schema: %w", err)
	}

	// Best-effort 0600 permissions on the DB file (ignored on platforms where unsupported).
	_ = os.Chmod(trimmed, 0o600)

	s := &StatsStore{
		db:         db,
		dbPath:     trimmed,
		opCh:       make(chan statsWriteOp, defaultStatsQueueSize),
		doneCh:     make(chan struct{}),
		pruneEvery: defaultStatsPruneEvery,
		maxAge:     defaultStatsMaxAge,
		maxRows:    defaultStatsMaxRows,
	}
	go s.writerLoop()
	return s, nil
}

func (s *StatsStore) writerLoop() {
	defer close(s.doneCh)
	for op := range s.opCh {
		if op.flush != nil {
			close(op.flush)
			continue
		}
		if op.clear != nil {
			op.clear <- s.clearLocked()
			continue
		}
		s.writeEntry(op.entry, op.failed, op.tsUnix)
	}
}

func (s *StatsStore) writeEntry(entry QueryLogEntry, failed bool, tsUnix int64) {
	if tsUnix == 0 {
		tsUnix = time.Now().Unix()
	}
	answers := entry.Answers
	if answers == nil {
		answers = []string{}
	}
	answersJSON, err := json.Marshal(answers)
	if err != nil {
		answersJSON = []byte("[]")
	}

	tx, err := s.db.Begin()
	if err != nil {
		return
	}

	_, err = tx.Exec(
		`INSERT INTO query_logs (ts_unix, timestamp, domain, qtype, protocol, rcode, answers_json, bytes_in, bytes_out, latency_ms, status)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		tsUnix,
		entry.Timestamp,
		entry.Domain,
		entry.QType,
		entry.Protocol,
		entry.RCode,
		string(answersJSON),
		entry.BytesIn,
		entry.BytesOut,
		entry.LatencyMs,
		entry.Status,
	)
	if err != nil {
		_ = tx.Rollback()
		return
	}

	if entry.Domain != "" && entry.Domain != "unknown" {
		lastIP := ""
		if len(answers) > 0 {
			lastIP = answers[0]
		}
		bytesTotal := int64(entry.BytesIn + entry.BytesOut)
		_, err = tx.Exec(
			`INSERT INTO domain_stats (domain, queries, bytes_in, bytes_out, bytes_total, last_ip, last_latency_ms, updated_at)
			 VALUES (?, 1, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(domain) DO UPDATE SET
			   queries = domain_stats.queries + 1,
			   bytes_in = domain_stats.bytes_in + excluded.bytes_in,
			   bytes_out = domain_stats.bytes_out + excluded.bytes_out,
			   bytes_total = domain_stats.bytes_total + excluded.bytes_total,
			   last_ip = CASE WHEN excluded.last_ip != '' THEN excluded.last_ip ELSE domain_stats.last_ip END,
			   last_latency_ms = excluded.last_latency_ms,
			   updated_at = excluded.updated_at`,
			entry.Domain,
			entry.BytesIn,
			entry.BytesOut,
			bytesTotal,
			lastIP,
			entry.LatencyMs,
			tsUnix,
		)
		if err != nil {
			_ = tx.Rollback()
			return
		}
	}

	failedInt := int64(0)
	if failed {
		failedInt = 1
	}
	_, err = tx.Exec(
		`UPDATE totals SET
		   queries_total = queries_total + 1,
		   queries_failed = queries_failed + ?,
		   bytes_sent = bytes_sent + ?,
		   bytes_received = bytes_received + ?,
		   last_latency_ms = CASE WHEN ? = 0 THEN ? ELSE last_latency_ms END
		 WHERE id = 1`,
		failedInt,
		int64(entry.BytesIn),
		int64(entry.BytesOut),
		failedInt,
		entry.LatencyMs,
	)
	if err != nil {
		_ = tx.Rollback()
		return
	}

	if err := tx.Commit(); err != nil {
		return
	}

	s.writeCount++
	if s.pruneEvery > 0 && s.writeCount%s.pruneEvery == 0 {
		s.prune(tsUnix)
	}
}

func (s *StatsStore) prune(nowUnix int64) {
	if s.maxAge > 0 {
		cutoff := nowUnix - int64(s.maxAge.Seconds())
		_, _ = s.db.Exec(`DELETE FROM query_logs WHERE ts_unix < ?`, cutoff)
	}
	if s.maxRows > 0 {
		_, _ = s.db.Exec(
			`DELETE FROM query_logs WHERE id <= (SELECT id FROM query_logs ORDER BY id DESC LIMIT 1 OFFSET ?)`,
			s.maxRows,
		)
	}
}

func (s *StatsStore) clearLocked() error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin clear stats tx: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM query_logs`); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("clear query_logs: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM domain_stats`); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("clear domain_stats: %w", err)
	}
	if _, err := tx.Exec(
		`UPDATE totals SET queries_total = 0, queries_failed = 0, bytes_sent = 0, bytes_received = 0, last_latency_ms = 0 WHERE id = 1`,
	); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("reset totals: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit clear stats tx: %w", err)
	}
	return nil
}

// Record enqueues a DNS query telemetry entry for asynchronous persistence without blocking callers.
func (s *StatsStore) Record(entry QueryLogEntry, failed bool) {
	s.recordAt(entry, failed, time.Now().Unix())
}

func (s *StatsStore) recordAt(entry QueryLogEntry, failed bool, tsUnix int64) {
	if s == nil {
		return
	}
	if len(entry.Answers) > 0 {
		cp := make([]string, len(entry.Answers))
		copy(cp, entry.Answers)
		entry.Answers = cp
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return
	}
	select {
	case s.opCh <- statsWriteOp{entry: entry, failed: failed, tsUnix: tsUnix}:
	default:
		// Drop rather than stalling DNS forwarding if the queue is saturated.
	}
}

// Flush blocks until all previously queued writes have been committed to SQLite.
func (s *StatsStore) Flush() {
	if s == nil {
		return
	}
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		<-s.doneCh
		return
	}
	ch := make(chan struct{})
	s.opCh <- statsWriteOp{flush: ch}
	s.mu.RUnlock()
	<-ch
}

// Clear flushes pending writes, deletes all query logs and domain stats, and resets totals to zero.
func (s *StatsStore) Clear() error {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return errors.New("stats store is closed")
	}
	errCh := make(chan error, 1)
	s.opCh <- statsWriteOp{clear: errCh}
	s.mu.RUnlock()
	return <-errCh
}

// Totals returns the cumulative persisted counters.
func (s *StatsStore) Totals() StatsTotals {
	if s == nil {
		return StatsTotals{}
	}
	s.dbMu.RLock()
	defer s.dbMu.RUnlock()
	if s.db == nil {
		return StatsTotals{}
	}

	var t StatsTotals
	_ = s.db.QueryRow(
		`SELECT queries_total, queries_failed, bytes_sent, bytes_received, last_latency_ms FROM totals WHERE id = 1`,
	).Scan(&t.QueriesTotal, &t.QueriesFailed, &t.BytesSent, &t.BytesReceived, &t.LastLatencyMs)
	return t
}

// QueryLog returns up to limit most recent DNS query entries (newest first).
func (s *StatsStore) QueryLog(limit int) []QueryLogEntry {
	if s == nil {
		return []QueryLogEntry{}
	}
	if limit <= 0 {
		limit = maxQueryLogEntries
	}
	s.dbMu.RLock()
	defer s.dbMu.RUnlock()
	if s.db == nil {
		return []QueryLogEntry{}
	}

	rows, err := s.db.Query(
		`SELECT id, timestamp, domain, qtype, protocol, rcode, answers_json, bytes_in, bytes_out, latency_ms, status
		 FROM query_logs
		 ORDER BY id DESC
		 LIMIT ?`,
		limit,
	)
	if err != nil {
		return []QueryLogEntry{}
	}
	defer rows.Close()

	out := make([]QueryLogEntry, 0)
	for rows.Next() {
		var e QueryLogEntry
		var answersJSON string
		if err := rows.Scan(
			&e.ID,
			&e.Timestamp,
			&e.Domain,
			&e.QType,
			&e.Protocol,
			&e.RCode,
			&answersJSON,
			&e.BytesIn,
			&e.BytesOut,
			&e.LatencyMs,
			&e.Status,
		); err != nil {
			continue
		}
		var answers []string
		if answersJSON != "" {
			_ = json.Unmarshal([]byte(answersJSON), &answers)
		}
		if answers == nil {
			answers = []string{}
		}
		e.Answers = answers
		out = append(out, e)
	}
	return out
}

// TopDomains returns up to limit domains ordered by query count, total bytes, and domain name.
func (s *StatsStore) TopDomains(limit int) []DomainStat {
	if s == nil {
		return []DomainStat{}
	}
	if limit <= 0 {
		limit = 20
	}
	s.dbMu.RLock()
	defer s.dbMu.RUnlock()
	if s.db == nil {
		return []DomainStat{}
	}

	rows, err := s.db.Query(
		`SELECT domain, queries, bytes_total, bytes_in, bytes_out, last_ip, last_latency_ms
		 FROM domain_stats
		 ORDER BY queries DESC, bytes_total DESC, domain ASC
		 LIMIT ?`,
		limit,
	)
	if err != nil {
		return []DomainStat{}
	}
	defer rows.Close()

	out := make([]DomainStat, 0)
	for rows.Next() {
		var st DomainStat
		if err := rows.Scan(
			&st.Domain,
			&st.Queries,
			&st.BytesTotal,
			&st.BytesIn,
			&st.BytesOut,
			&st.LastIP,
			&st.LastLatencyMs,
		); err != nil {
			continue
		}
		out = append(out, st)
	}
	return out
}

// Close drains all queued writes and closes the underlying SQLite database.
func (s *StatsStore) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		<-s.doneCh
		return nil
	}
	s.closed = true
	close(s.opCh)
	s.mu.Unlock()

	<-s.doneCh

	s.dbMu.Lock()
	defer s.dbMu.Unlock()
	if s.db == nil {
		return nil
	}
	err := s.db.Close()
	s.db = nil
	return err
}
