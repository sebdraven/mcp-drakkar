package muninn

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// A session belongs to an owner, the opaque token of the server process that
// started or resumed it. Several owners can each have sessions open at once;
// only the owner of an open session may write to it or close it.

// StartSession opens a session for owner and closes that owner's open
// session, if any, which it returns as closed. Other owners' sessions are left
// alone.
func (s *Store) StartSession(ctx context.Context, owner, ownerLabel, title string) (started, closed *Session, err error) {
	if s.readOnly {
		return nil, nil, ErrReadOnly
	}
	if owner == "" {
		return nil, nil, errors.New("owner is required")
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
	open, err := querySessions(ctx, tx, `WHERE owner = ? AND closed_at IS NULL ORDER BY created_at DESC, id DESC`, owner)
	if err != nil {
		return nil, nil, err
	}
	for i := range open {
		if _, err := tx.ExecContext(ctx, `UPDATE sessions SET closed_at = ? WHERE id = ?`, now, open[i].ID); err != nil {
			return nil, nil, err
		}
		open[i].ClosedAt = now
	}
	if len(open) > 0 {
		closed = &open[0]
	}
	started = &Session{ID: newID(), Title: title, CreatedAt: now, OwnerLabel: ownerLabel, owner: owner}
	if _, err := tx.ExecContext(ctx, `INSERT INTO sessions (id, title, created_at, owner, owner_label) VALUES (?, ?, ?, ?, ?)`,
		started.ID, started.Title, started.CreatedAt, owner, ownerLabel); err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	return started, closed, nil
}

// CloseSession closes sessionID if it is open and belongs to owner.
func (s *Store) CloseSession(ctx context.Context, owner, sessionID string) (*Session, error) {
	if s.readOnly {
		return nil, ErrReadOnly
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	sess, err := writableSession(ctx, tx, owner, sessionID)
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

// ResumeSession hands the open session sessionID to owner, for instance after
// a restart of the server, whose owner token is then lost. A session with no
// owner, as every session created before owners existed, or already held by
// owner, is resumed as is. A session held by another owner is refused unless
// force is set: the store cannot tell a live process from one that has ended,
// and force takes the session over, after which its former owner can no longer
// write to it. The owner's other open sessions stay open.
func (s *Store) ResumeSession(ctx context.Context, owner, ownerLabel, sessionID string, force bool) (*Session, error) {
	if s.readOnly {
		return nil, ErrReadOnly
	}
	if owner == "" {
		return nil, errors.New("owner is required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	sess, err := sessionByID(ctx, tx, sessionID)
	if err != nil {
		return nil, err
	}
	if sess.ClosedAt != "" {
		return nil, fmt.Errorf("%w: session %s was closed at %s and cannot be resumed; start a new one", ErrSessionClosed, sess.ID, sess.ClosedAt)
	}
	if sess.owner != "" && sess.owner != owner && !force {
		return nil, fmt.Errorf("%w: session %s is held by %q; resume it with force to take it over, after which that process can no longer write to it", ErrNotOwner, sess.ID, sess.OwnerLabel)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE sessions SET owner = ?, owner_label = ? WHERE id = ?`, owner, ownerLabel, sess.ID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	sess.owner, sess.OwnerLabel = owner, ownerLabel
	return sess, nil
}

// writableSession returns sessionID if it is open and belongs to owner. It is
// the only way a write finds its session: none falls back to another one.
func writableSession(ctx context.Context, q querier, owner, sessionID string) (*Session, error) {
	if sessionID == "" {
		return nil, ErrNoActiveSession
	}
	sess, err := sessionByID(ctx, q, sessionID)
	if err != nil {
		return nil, err
	}
	if sess.ClosedAt != "" {
		return nil, fmt.Errorf("%w: session %s was closed at %s", ErrSessionClosed, sess.ID, sess.ClosedAt)
	}
	if owner == "" || sess.owner != owner {
		return nil, fmt.Errorf("%w: session %s is held by %q, not by this one; trace_session_resume hands it over", ErrNotOwner, sess.ID, sess.OwnerLabel)
	}
	return sess, nil
}

// ActiveSessions returns every open session, newest first, whoever owns it.
func (s *Store) ActiveSessions(ctx context.Context) ([]Session, error) {
	return querySessions(ctx, s.db, `WHERE closed_at IS NULL ORDER BY created_at DESC, id DESC`)
}

// Session returns an error wrapping ErrNotFound for an unknown id.
func (s *Store) Session(ctx context.Context, id string) (*Session, error) {
	return sessionByID(ctx, s.db, id)
}

func sessionByID(ctx context.Context, q querier, id string) (*Session, error) {
	list, err := querySessions(ctx, q, `WHERE id = ?`, id)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("%w: no session %q", ErrNotFound, id)
	}
	return &list[0], nil
}

func querySessions(ctx context.Context, q querier, where string, args ...any) ([]Session, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, title, created_at, COALESCE(closed_at, ''), owner, owner_label FROM sessions `+where, args...)
	if err != nil {
		return nil, err
	}
	out := []Session{}
	for rows.Next() {
		var x Session
		if err := rows.Scan(&x.ID, &x.Title, &x.CreatedAt, &x.ClosedAt, &x.owner, &x.OwnerLabel); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, x)
	}
	return out, closeRows(rows)
}

// Sessions lists every session, oldest first, with its counts.
func (s *Store) Sessions(ctx context.Context) ([]SessionSummary, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT s.id, s.title, s.created_at, COALESCE(s.closed_at, ''), s.owner_label,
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
		if err := rows.Scan(&x.ID, &x.Title, &x.CreatedAt, &x.ClosedAt, &x.OwnerLabel,
			&x.Counts.Observations, &x.Counts.Claims, &x.Counts.Anchors, &x.Counts.Triples); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}
