package muninn

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// StartSession opens a session and closes the one that was active, if any,
// which it returns as closed.
func (s *Store) StartSession(ctx context.Context, title string) (started, closed *Session, err error) {
	if s.readOnly {
		return nil, nil, ErrReadOnly
	}
	title = strings.TrimSpace(title)
	if title == "" {
		return nil, nil, errors.New("title is required: say what this analysis is about")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback() }()

	now := s.stamp()
	prev, err := activeSession(ctx, tx)
	switch {
	case errors.Is(err, ErrNoActiveSession):
	case err != nil:
		return nil, nil, err
	default:
		if _, err := tx.ExecContext(ctx, `UPDATE sessions SET closed_at = ? WHERE id = ?`, now, prev.ID); err != nil {
			return nil, nil, err
		}
		prev.ClosedAt = now
		closed = prev
	}
	started = &Session{ID: newID(), Title: title, CreatedAt: now}
	if _, err := tx.ExecContext(ctx, `INSERT INTO sessions (id, title, created_at) VALUES (?, ?, ?)`, started.ID, started.Title, started.CreatedAt); err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	return started, closed, nil
}

// CloseSession closes the active session.
func (s *Store) CloseSession(ctx context.Context) (*Session, error) {
	if s.readOnly {
		return nil, ErrReadOnly
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	sess, err := activeSession(ctx, tx)
	if err != nil {
		return nil, err
	}
	sess.ClosedAt = s.stamp()
	if _, err := tx.ExecContext(ctx, `UPDATE sessions SET closed_at = ? WHERE id = ?`, sess.ClosedAt, sess.ID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return sess, nil
}

// ActiveSession returns ErrNoActiveSession when every session is closed.
func (s *Store) ActiveSession(ctx context.Context) (*Session, error) {
	return activeSession(ctx, s.db)
}

func activeSession(ctx context.Context, q querier) (*Session, error) {
	var sess Session
	err := q.QueryRowContext(ctx, `SELECT id, title, created_at FROM sessions WHERE closed_at IS NULL ORDER BY created_at DESC, id DESC LIMIT 1`).
		Scan(&sess.ID, &sess.Title, &sess.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoActiveSession
	}
	if err != nil {
		return nil, err
	}
	return &sess, nil
}

// Session returns an error wrapping ErrNotFound for an unknown id.
func (s *Store) Session(ctx context.Context, id string) (*Session, error) {
	var sess Session
	err := s.db.QueryRowContext(ctx, `SELECT id, title, created_at, COALESCE(closed_at, '') FROM sessions WHERE id = ?`, id).
		Scan(&sess.ID, &sess.Title, &sess.CreatedAt, &sess.ClosedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: no session %q", ErrNotFound, id)
	}
	if err != nil {
		return nil, err
	}
	return &sess, nil
}

// Sessions lists every session, oldest first, with its counts.
func (s *Store) Sessions(ctx context.Context) ([]SessionSummary, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT s.id, s.title, s.created_at, COALESCE(s.closed_at, ''),
			(SELECT count(*) FROM observations o WHERE o.session_id = s.id),
			(SELECT count(*) FROM claims c WHERE c.session_id = s.id),
			(SELECT count(*) FROM anchors a JOIN claims c ON c.id = a.claim_id WHERE c.session_id = s.id),
			(SELECT count(*) FROM triples t JOIN claims c ON c.id = t.claim_id WHERE c.session_id = s.id)
		FROM sessions s
		ORDER BY s.created_at, s.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SessionSummary{}
	for rows.Next() {
		var x SessionSummary
		if err := rows.Scan(&x.ID, &x.Title, &x.CreatedAt, &x.ClosedAt,
			&x.Counts.Observations, &x.Counts.Claims, &x.Counts.Anchors, &x.Counts.Triples); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}
