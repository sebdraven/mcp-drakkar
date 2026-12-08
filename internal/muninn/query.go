package muninn

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// maxEnvelopeBytes bounds what ObservationDetail inlines; the hash is always
// computed over the whole file.
const maxEnvelopeBytes = 32 << 20

// Every read below drains its rows before the next query: the writer has a
// single connection, and a nested query would wait for it forever.

func (s *Store) observations(ctx context.Context, where string, arg any) ([]Observation, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, session_id, created_at, tool, job_id, argv,
			drakkar_version, server_version, exit_code, complete, timed_out, cancelled,
			out_dir, report_path, envelope_sha256, report_sha256
		FROM observations WHERE `+where+` ORDER BY created_at, id`, arg)
	if err != nil {
		return nil, err
	}
	out := []Observation{}
	for rows.Next() {
		var o Observation
		var argv string
		if err := rows.Scan(&o.ID, &o.SessionID, &o.CreatedAt, &o.Tool, &o.JobID, &argv,
			&o.DrakkarVersion, &o.ServerVersion, &o.ExitCode, &o.Complete, &o.TimedOut, &o.Cancelled,
			&o.OutDir, &o.ReportPath, &o.EnvelopeSHA256, &o.ReportSHA256); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if err := json.Unmarshal([]byte(argv), &o.Argv); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("observation %s: argv: %w", o.ID, err)
		}
		o.Inputs = []Input{}
		out = append(out, o)
	}
	if err := closeRows(rows); err != nil {
		return nil, err
	}

	byID := make(map[string]int, len(out))
	for i, o := range out {
		byID[o.ID] = i
	}
	rows, err = s.db.QueryContext(ctx, `SELECT i.observation_id, i.argv_index, i.path, i.sha256
		FROM observation_inputs i JOIN observations o ON o.id = i.observation_id
		WHERE o.`+where+` ORDER BY i.observation_id, i.argv_index`, arg)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id string
		var x Input
		if err := rows.Scan(&id, &x.ArgvIndex, &x.Path, &x.SHA256); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if i, ok := byID[id]; ok {
			out[i].Inputs = append(out[i].Inputs, x)
		}
	}
	return out, closeRows(rows)
}

func (s *Store) sessionObservations(ctx context.Context, sessionID string) ([]Observation, error) {
	return s.observations(ctx, "session_id = ?", sessionID)
}

// Observation returns an error wrapping ErrNotFound for an unknown id.
func (s *Store) Observation(ctx context.Context, id string) (*Observation, error) {
	obs, err := s.observations(ctx, "id = ?", id)
	if err != nil {
		return nil, err
	}
	if len(obs) == 0 {
		return nil, fmt.Errorf("%w: no observation %q", ErrNotFound, id)
	}
	return &obs[0], nil
}

func (s *Store) claims(ctx context.Context, sessionID string) ([]Claim, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, session_id, created_at, text, kind, confidence
		FROM claims WHERE session_id = ? ORDER BY created_at, id`, sessionID)
	if err != nil {
		return nil, err
	}
	out := []Claim{}
	for rows.Next() {
		var c Claim
		if err := rows.Scan(&c.ID, &c.SessionID, &c.CreatedAt, &c.Text, &c.Kind, &c.Confidence); err != nil {
			_ = rows.Close()
			return nil, err
		}
		c.Supports = []string{}
		c.DerivesFrom = []string{}
		c.Status = StatusActive
		out = append(out, c)
	}
	if err := closeRows(rows); err != nil {
		return nil, err
	}
	byID := make(map[string]int, len(out))
	for i, c := range out {
		byID[c.ID] = i
	}

	links := func(query string, add func(c *Claim, target string)) error {
		rows, err := s.db.QueryContext(ctx, query, sessionID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id, target string
			if err := rows.Scan(&id, &target); err != nil {
				_ = rows.Close()
				return err
			}
			if i, ok := byID[id]; ok {
				add(&out[i], target)
			}
		}
		return closeRows(rows)
	}
	if err := links(`SELECT l.claim_id, l.observation_id FROM claim_supports l JOIN claims c ON c.id = l.claim_id
		WHERE c.session_id = ? ORDER BY l.claim_id, l.position`,
		func(c *Claim, t string) { c.Supports = append(c.Supports, t) }); err != nil {
		return nil, err
	}
	if err := links(`SELECT l.claim_id, l.derives_from FROM claim_derivations l JOIN claims c ON c.id = l.claim_id
		WHERE c.session_id = ? ORDER BY l.claim_id, l.position`,
		func(c *Claim, t string) { c.DerivesFrom = append(c.DerivesFrom, t) }); err != nil {
		return nil, err
	}

	for _, c := range out {
		if c.Kind != KindRetraction || len(c.DerivesFrom) != 1 {
			continue
		}
		if i, ok := byID[c.DerivesFrom[0]]; ok && out[i].RetractedBy == "" {
			out[i].Status = StatusRetracted
			out[i].RetractedBy = c.ID
		}
	}
	return out, nil
}

func (s *Store) anchors(ctx context.Context, sessionID string) ([]Anchor, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.id, a.claim_id, a.created_at, a.observation_id, a.kind, a.origin,
			a.apk_sha256, a.dex, a.dex_sha256, a.class_desc, a.method_sig, a.bytecode_offset,
			a.elf, a.elf_sha256, a.arch, a.address, a.function_addr, a.entry
		FROM anchors a JOIN claims c ON c.id = a.claim_id
		WHERE c.session_id = ? ORDER BY a.created_at, a.id`, sessionID)
	if err != nil {
		return nil, err
	}
	out := []Anchor{}
	for rows.Next() {
		var a Anchor
		var offset sql.NullInt64
		if err := rows.Scan(&a.ID, &a.ClaimID, &a.CreatedAt, &a.ObservationID, &a.Kind, &a.Origin,
			&a.APKSHA256, &a.DEX, &a.DEXSHA256, &a.Class, &a.Method, &offset,
			&a.ELF, &a.ELFSHA256, &a.Arch, &a.Address, &a.Function, &a.Entry); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if offset.Valid {
			v := offset.Int64
			a.Offset = &v
		}
		out = append(out, a)
	}
	return out, closeRows(rows)
}

func (s *Store) triples(ctx context.Context, sessionID string) ([]Triple, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT t.id, t.claim_id, t.created_at, t.subject, t.predicate, t.object
		FROM triples t JOIN claims c ON c.id = t.claim_id
		WHERE c.session_id = ? ORDER BY t.created_at, t.id`, sessionID)
	if err != nil {
		return nil, err
	}
	out := []Triple{}
	for rows.Next() {
		var t Triple
		if err := rows.Scan(&t.ID, &t.ClaimID, &t.CreatedAt, &t.Subject, &t.Predicate, &t.Object); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, t)
	}
	return out, closeRows(rows)
}

func closeRows(rows *sql.Rows) error {
	err := rows.Err()
	if cerr := rows.Close(); err == nil {
		err = cerr
	}
	return err
}

// Graph is the whole session as nodes and typed edges.
func (s *Store) Graph(ctx context.Context, sessionID string) (*Graph, error) {
	ex, err := s.read(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	g := &Graph{
		Observations: ex.Observations,
		Claims:       ex.Claims,
		Edges:        []Edge{},
		Anchors:      ex.Anchors,
		Triples:      ex.Triples,
	}
	for _, c := range ex.Claims {
		for _, o := range c.Supports {
			g.Edges = append(g.Edges, Edge{From: c.ID, To: o, Type: EdgeSupports})
		}
		kind := EdgeDerives
		if c.Kind == KindRetraction {
			kind = EdgeRetracts
		}
		for _, d := range c.DerivesFrom {
			g.Edges = append(g.Edges, Edge{From: c.ID, To: d, Type: kind})
		}
	}
	return g, nil
}

// ObservationDetail is an observation with the envelope.json it names, checked
// against the hash taken when it was recorded.
type ObservationDetail struct {
	Observation  Observation     `json:"observation"`
	Integrity    string          `json:"integrity"`
	EnvelopePath string          `json:"envelope_path"`
	SHA256Now    string          `json:"envelope_sha256_now,omitempty"`
	Envelope     json.RawMessage `json:"envelope"`
	Note         string          `json:"note,omitempty"`
}

func (s *Store) ObservationDetail(ctx context.Context, id string) (*ObservationDetail, error) {
	o, err := s.Observation(ctx, id)
	if err != nil {
		return nil, err
	}
	return CheckEnvelope(*o)
}

// EnvelopeIntegrity hashes OutDir/envelope.json: missing if it is gone,
// mismatch if its SHA-256 is no longer the recorded one. sum is "" when missing.
func EnvelopeIntegrity(o Observation) (integrity, sum string, err error) {
	path := filepath.Join(o.OutDir, EnvelopeFile)
	sum, err = HashFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return IntegrityMissing, "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("reading %s: %w", path, err)
	}
	if sum == o.EnvelopeSHA256 {
		return IntegrityOK, sum, nil
	}
	return IntegrityMismatch, sum, nil
}

// CheckEnvelope reads OutDir/envelope.json, with its EnvelopeIntegrity.
func CheckEnvelope(o Observation) (*ObservationDetail, error) {
	d := &ObservationDetail{Observation: o, EnvelopePath: filepath.Join(o.OutDir, EnvelopeFile)}
	integrity, sum, err := EnvelopeIntegrity(o)
	if err != nil {
		return nil, err
	}
	d.Integrity, d.SHA256Now = integrity, sum
	if integrity == IntegrityMissing {
		return d, nil
	}
	fi, err := os.Stat(d.EnvelopePath)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", d.EnvelopePath, err)
	}
	if fi.Size() > maxEnvelopeBytes {
		d.Note = fmt.Sprintf("envelope.json is %d bytes, more than the %d this view inlines; read it at envelope_path", fi.Size(), maxEnvelopeBytes)
		return d, nil
	}
	raw, err := os.ReadFile(d.EnvelopePath)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", d.EnvelopePath, err)
	}
	if !json.Valid(raw) {
		d.Note = "envelope.json is not valid JSON"
		return d, nil
	}
	d.Envelope = raw
	return d, nil
}
