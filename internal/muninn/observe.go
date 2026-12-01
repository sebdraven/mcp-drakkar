package muninn

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ObservationInput is what service.Do knows about a call once envelope.json is
// on disk. Owner and SessionID are those captured when the call started.
type ObservationInput struct {
	Owner          string
	SessionID      string
	Tool           string
	JobID          string
	Argv           []string
	DrakkarVersion string
	ServerVersion  string
	ExitCode       int
	Complete       bool
	TimedOut       bool
	Cancelled      bool
	OutDir         string
	ReportPath     string
	EnvelopePath   string
}

// RecordObservation stores the call in in.SessionID and returns its id. With
// no session it records nothing and returns "". A session that is closed, or
// no longer held by in.Owner, records nothing either, and the error says why.
func (s *Store) RecordObservation(ctx context.Context, in ObservationInput) (string, error) {
	if s.readOnly {
		return "", ErrReadOnly
	}
	if in.SessionID == "" {
		return "", nil
	}
	// Checked before any hashing too, which takes time.
	if _, err := writableSession(ctx, s.db, in.Owner, in.SessionID); err != nil {
		return "", err
	}

	envSum, err := HashFile(in.EnvelopePath)
	if err != nil {
		return "", fmt.Errorf("hashing %s: %w", in.EnvelopePath, err)
	}
	reportSum := ""
	if in.ReportPath != "" {
		if fi, err := os.Stat(in.ReportPath); err == nil && fi.Mode().IsRegular() {
			if reportSum, err = HashFile(in.ReportPath); err != nil {
				return "", fmt.Errorf("hashing %s: %w", in.ReportPath, err)
			}
		}
	}
	inputs, err := collectInputs(in.Argv, in.OutDir)
	if err != nil {
		return "", err
	}
	argv, err := json.Marshal(in.Argv)
	if err != nil {
		return "", err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	// The session may have been closed or taken over meanwhile.
	sess, err := writableSession(ctx, tx, in.Owner, in.SessionID)
	if err != nil {
		return "", err
	}
	id := newID()
	if _, err := tx.ExecContext(ctx, `INSERT INTO observations (id, session_id, created_at, tool, job_id, argv,
			drakkar_version, server_version, exit_code, complete, timed_out, cancelled,
			out_dir, report_path, envelope_sha256, report_sha256)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, sess.ID, s.stamp(), in.Tool, in.JobID, string(argv),
		in.DrakkarVersion, in.ServerVersion, in.ExitCode, b2i(in.Complete), b2i(in.TimedOut), b2i(in.Cancelled),
		in.OutDir, in.ReportPath, envSum, reportSum); err != nil {
		return "", err
	}
	for _, x := range inputs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO observation_inputs (observation_id, argv_index, path, sha256) VALUES (?, ?, ?, ?)`,
			id, x.ArgvIndex, x.Path, x.SHA256); err != nil {
			return "", err
		}
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return id, nil
}

// collectInputs hashes every argv element, or the value of a --flag=value
// element, that is an absolute path to an existing regular file outside outDir.
// argv[0] is the engine itself, which drakkar_version identifies, and is skipped.
func collectInputs(argv []string, outDir string) ([]Input, error) {
	out := []Input{}
	seen := map[string]bool{}
	for i, arg := range argv {
		if i == 0 {
			continue
		}
		p := arg
		if strings.HasPrefix(arg, "-") {
			_, v, ok := strings.Cut(arg, "=")
			if !ok {
				continue
			}
			p = v
		}
		if !filepath.IsAbs(p) || seen[p] || within(outDir, p) {
			continue
		}
		fi, err := os.Stat(p)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		sum, err := HashFile(p)
		if err != nil {
			return nil, fmt.Errorf("hashing input %s: %w", p, err)
		}
		seen[p] = true
		out = append(out, Input{ArgvIndex: i, Path: p, SHA256: sum})
	}
	return out, nil
}

func within(dir, p string) bool {
	if dir == "" {
		return false
	}
	rel, err := filepath.Rel(filepath.Clean(dir), filepath.Clean(p))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// HashFile streams path through SHA-256 and returns the whole digest in hex.
func HashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
