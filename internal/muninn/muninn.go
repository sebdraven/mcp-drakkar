// Package muninn records what an analysis observed through Drakkar and what was
// asserted from it. mcp-drakkar is its only writer and records the observations
// itself; drakkar-muninn opens the same file read-only.
package muninn

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const (
	// EnvVar names the SQLite file. Unset, Muninn is off.
	EnvVar = "DRAKKAR_MUNINN_DB"
	// EnvelopeFile is the name service.Do gives the envelope it writes.
	EnvelopeFile = "envelope.json"

	SchemaVersion = 2

	busyTimeoutMS = 5000
	// Fixed width, so that the text order of two timestamps is their time order.
	timeLayout = "2006-01-02T15:04:05.000000000Z"
)

var (
	ErrReadOnly        = errors.New("the Muninn database is open read-only")
	ErrNoActiveSession = errors.New("no active session: call trace_session_start, or trace_session_resume, first")
	ErrNotFound        = errors.New("not found")
	ErrSessionClosed   = errors.New("the session is closed")
	ErrNotOwner        = errors.New("the session belongs to another server process")
)

// Store is one Muninn database, open for writing or read-only.
type Store struct {
	db       *sql.DB
	path     string
	readOnly bool
	now      func() time.Time
}

// Open opens or creates the Muninn database for writing, in WAL mode.
func Open(path string) (*Store, error) { return open(path, false) }

// OpenReadOnly opens an existing Muninn database with mode=ro; every write fails.
func OpenReadOnly(path string) (*Store, error) { return open(path, true) }

func open(path string, readOnly bool) (*Store, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("the Muninn database path must be absolute, got %q", path)
	}
	path = filepath.Clean(path)
	if readOnly {
		if _, err := os.Stat(path); err != nil {
			return nil, fmt.Errorf("opening the Muninn database %s: %w", path, err)
		}
	}
	db, err := sql.Open("sqlite", dsn(path, readOnly))
	if err != nil {
		return nil, fmt.Errorf("opening the Muninn database %s: %w", path, err)
	}
	if !readOnly {
		// One connection: the writer's transactions never contend with each other.
		db.SetMaxOpenConns(1)
	}
	s := &Store{db: db, path: path, readOnly: readOnly, now: time.Now}
	ctx := context.Background()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("opening the Muninn database %s: %w", path, err)
	}
	if readOnly {
		err = s.checkSchema(ctx, db)
	} else {
		err = s.migrate(ctx)
	}
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func dsn(path string, readOnly bool) string {
	name := "file:" + strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(path)
	busy := fmt.Sprintf("_pragma=busy_timeout(%d)", busyTimeoutMS)
	if readOnly {
		return name + "?mode=ro&" + busy + "&_pragma=query_only(1)"
	}
	return name + "?mode=rwc&" + busy + "&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"
}

func (s *Store) Path() string   { return s.path }
func (s *Store) ReadOnly() bool { return s.readOnly }
func (s *Store) Close() error   { return s.db.Close() }

func (s *Store) stamp() string { return s.now().UTC().Format(timeLayout) }

type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// migrate creates a new database at version 1, then applies every migration
// up to SchemaVersion, all in one transaction.
func (s *Store) migrate(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var versioned, tables int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'schema_version'`).Scan(&versioned); err != nil {
		return err
	}
	if versioned == 0 {
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`).Scan(&tables); err != nil {
			return err
		}
		if tables > 0 {
			return fmt.Errorf("%s is not a Muninn database: it has tables but no schema_version", s.path)
		}
		for _, stmt := range schemaV1() {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("creating the Muninn schema: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_version (version) VALUES (1)`); err != nil {
			return err
		}
	}
	version, err := s.schemaVersion(ctx, tx)
	if err != nil {
		return err
	}
	if version < 1 || version > SchemaVersion {
		return fmt.Errorf("%s has schema version %d, and this build only knows versions 1 to %d", s.path, version, SchemaVersion)
	}
	for ; version < SchemaVersion; version++ {
		for _, stmt := range migrations[version] {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("migrating %s from schema version %d: %w", s.path, version, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE schema_version SET version = ?`, version+1); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) checkSchema(ctx context.Context, q querier) error {
	version, err := s.schemaVersion(ctx, q)
	if err != nil {
		return err
	}
	if version < SchemaVersion {
		return fmt.Errorf("%s has schema version %d, and this build only knows version %d: open it once with mcp-drakkar, which migrates it", s.path, version, SchemaVersion)
	}
	if version != SchemaVersion {
		return fmt.Errorf("%s has schema version %d, and this build only knows version %d", s.path, version, SchemaVersion)
	}
	return nil
}

func (s *Store) schemaVersion(ctx context.Context, q querier) (int, error) {
	rows, err := q.QueryContext(ctx, `SELECT version FROM schema_version`)
	if err != nil {
		return 0, fmt.Errorf("%s is not a Muninn database: %w", s.path, err)
	}
	var versions []int
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			_ = rows.Close()
			return 0, err
		}
		versions = append(versions, v)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if len(versions) != 1 {
		return 0, fmt.Errorf("%s has %d schema_version rows, expected exactly one", s.path, len(versions))
	}
	return versions[0], nil
}

// migrations[v] takes a database from schema version v to v+1.
var migrations = map[int][]string{
	// Sessions get an owner, the opaque token of the server process that may
	// write to them, so that several processes can each have one open at once.
	// Sessions created before keep owner '' and must be resumed to be written to.
	1: {
		`DROP INDEX sessions_one_active`,
		`DROP TRIGGER sessions_close_only`,
		`ALTER TABLE sessions ADD COLUMN owner TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sessions ADD COLUMN owner_label TEXT NOT NULL DEFAULT ''`,
		`CREATE INDEX sessions_open_owner ON sessions (owner) WHERE closed_at IS NULL`,
		// An open session may be closed once, or handed to another owner; a
		// closed one never changes again.
		`CREATE TRIGGER sessions_close_or_reown BEFORE UPDATE ON sessions
			WHEN OLD.closed_at IS NOT NULL
				OR NEW.id IS NOT OLD.id OR NEW.title IS NOT OLD.title OR NEW.created_at IS NOT OLD.created_at
				OR (NEW.closed_at IS NOT NULL AND (NEW.owner IS NOT OLD.owner OR NEW.owner_label IS NOT OLD.owner_label))
			BEGIN SELECT RAISE(ABORT, 'a Muninn session can only be closed once, or handed to another owner while open'); END`,
	},
}

// schemaV1 is the first schema; migrations bring it to SchemaVersion.
func schemaV1() []string {
	stmts := []string{
		`CREATE TABLE schema_version (version INTEGER NOT NULL)`,
		`CREATE TABLE sessions (
			id         TEXT PRIMARY KEY,
			title      TEXT NOT NULL,
			created_at TEXT NOT NULL,
			closed_at  TEXT
		)`,
		`CREATE UNIQUE INDEX sessions_one_active ON sessions ((closed_at IS NULL)) WHERE closed_at IS NULL`,
		`CREATE TABLE observations (
			id              TEXT PRIMARY KEY,
			session_id      TEXT NOT NULL REFERENCES sessions (id),
			created_at      TEXT NOT NULL,
			tool            TEXT NOT NULL,
			job_id          TEXT NOT NULL DEFAULT '',
			argv            TEXT NOT NULL,
			drakkar_version TEXT NOT NULL,
			server_version  TEXT NOT NULL,
			exit_code       INTEGER NOT NULL,
			complete        INTEGER NOT NULL,
			timed_out       INTEGER NOT NULL,
			cancelled       INTEGER NOT NULL,
			out_dir         TEXT NOT NULL,
			report_path     TEXT NOT NULL DEFAULT '',
			envelope_sha256 TEXT NOT NULL,
			report_sha256   TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX observations_session ON observations (session_id, created_at, id)`,
		`CREATE TABLE observation_inputs (
			observation_id TEXT NOT NULL REFERENCES observations (id),
			argv_index     INTEGER NOT NULL,
			path           TEXT NOT NULL,
			sha256         TEXT NOT NULL,
			PRIMARY KEY (observation_id, argv_index)
		)`,
		`CREATE TABLE claims (
			id         TEXT PRIMARY KEY,
			session_id TEXT NOT NULL REFERENCES sessions (id),
			created_at TEXT NOT NULL,
			text       TEXT NOT NULL,
			kind       TEXT NOT NULL CHECK (kind IN ('fact', 'inference', 'hypothesis', 'conclusion', 'retraction')),
			confidence TEXT NOT NULL DEFAULT '' CHECK (confidence IN ('', 'low', 'medium', 'high'))
		)`,
		`CREATE INDEX claims_session ON claims (session_id, created_at, id)`,
		`CREATE TABLE claim_supports (
			claim_id       TEXT NOT NULL REFERENCES claims (id),
			position       INTEGER NOT NULL,
			observation_id TEXT NOT NULL REFERENCES observations (id),
			PRIMARY KEY (claim_id, position),
			UNIQUE (claim_id, observation_id)
		)`,
		`CREATE TABLE claim_derivations (
			claim_id     TEXT NOT NULL REFERENCES claims (id),
			position     INTEGER NOT NULL,
			derives_from TEXT NOT NULL REFERENCES claims (id),
			PRIMARY KEY (claim_id, position),
			UNIQUE (claim_id, derives_from)
		)`,
		`CREATE INDEX claim_derivations_target ON claim_derivations (derives_from)`,
		`CREATE TABLE anchors (
			id              TEXT PRIMARY KEY,
			claim_id        TEXT NOT NULL REFERENCES claims (id),
			created_at      TEXT NOT NULL,
			observation_id  TEXT NOT NULL REFERENCES observations (id),
			kind            TEXT NOT NULL CHECK (kind IN ('java', 'native', 'resource')),
			origin          TEXT NOT NULL CHECK (origin IN ('app', 'third_party', 'unknown')),
			apk_sha256      TEXT NOT NULL DEFAULT '',
			dex             TEXT NOT NULL DEFAULT '',
			dex_sha256      TEXT NOT NULL DEFAULT '',
			class_desc      TEXT NOT NULL DEFAULT '',
			method_sig      TEXT NOT NULL DEFAULT '',
			bytecode_offset INTEGER,
			elf             TEXT NOT NULL DEFAULT '',
			elf_sha256      TEXT NOT NULL DEFAULT '',
			arch            TEXT NOT NULL DEFAULT '',
			address         TEXT NOT NULL DEFAULT '',
			function_addr   TEXT NOT NULL DEFAULT '',
			entry           TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX anchors_claim ON anchors (claim_id)`,
		`CREATE TABLE triples (
			id         TEXT PRIMARY KEY,
			claim_id   TEXT NOT NULL REFERENCES claims (id),
			created_at TEXT NOT NULL,
			subject    TEXT NOT NULL,
			predicate  TEXT NOT NULL,
			object     TEXT NOT NULL
		)`,
		`CREATE INDEX triples_claim ON triples (claim_id)`,
		// A session is only ever closed, and only once.
		`CREATE TRIGGER sessions_close_only BEFORE UPDATE ON sessions
			WHEN OLD.closed_at IS NOT NULL OR NEW.closed_at IS NULL
				OR NEW.id IS NOT OLD.id OR NEW.title IS NOT OLD.title OR NEW.created_at IS NOT OLD.created_at
			BEGIN SELECT RAISE(ABORT, 'a Muninn session can only be closed, and only once'); END`,
		`CREATE TRIGGER sessions_no_delete BEFORE DELETE ON sessions
			BEGIN SELECT RAISE(ABORT, 'Muninn sessions are never deleted'); END`,
	}
	for _, table := range []string{"observations", "observation_inputs", "claims", "claim_supports", "claim_derivations", "anchors", "triples"} {
		stmts = append(stmts,
			fmt.Sprintf(`CREATE TRIGGER %[1]s_no_update BEFORE UPDATE ON %[1]s BEGIN SELECT RAISE(ABORT, '%[1]s rows are immutable'); END`, table),
			fmt.Sprintf(`CREATE TRIGGER %[1]s_no_delete BEFORE DELETE ON %[1]s BEGIN SELECT RAISE(ABORT, '%[1]s rows are immutable'); END`, table),
		)
	}
	return stmts
}

// newID is a random UUID v4.
func newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
