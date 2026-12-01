package muninn

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	ownerA = "owner-a"
	ownerB = "owner-b"
)

func startAs(t *testing.T, s *Store, owner, title string) *Session {
	t.Helper()
	sess, _, err := s.StartSession(context.Background(), owner, owner+" label", title)
	if err != nil {
		t.Fatal(err)
	}
	return sess
}

// recordIn records an observation of sampleAPK as owner into session, and
// returns what RecordObservation returned.
func recordIn(t *testing.T, s *Store, owner, session string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	env := filepath.Join(out, EnvelopeFile)
	if err := os.WriteFile(env, []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	apk := filepath.Join(dir, "a.apk")
	if err := os.WriteFile(apk, sampleAPK, 0o644); err != nil {
		t.Fatal(err)
	}
	return s.RecordObservation(context.Background(), ObservationInput{
		Owner: owner, SessionID: session, Tool: "drakkar_cert",
		Argv: []string{"drakkar", apk}, OutDir: out, EnvelopePath: env,
	})
}

func observeIn(t *testing.T, s *Store, owner, session string) string {
	t.Helper()
	id, err := recordIn(t, s, owner, session)
	if err != nil || id == "" {
		t.Fatalf("observation not recorded: id=%q err=%v", id, err)
	}
	return id
}

func observationCount(t *testing.T, s *Store, session string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM observations WHERE session_id = ?`, session).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestTwoOwnersTraceInParallel(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	s1 := startAs(t, s, ownerA, "a")
	s2 := startAs(t, s, ownerB, "b")

	open, err := s.ActiveSessions(ctx)
	if err != nil || len(open) != 2 {
		t.Fatalf("B's start closed A's session: open = %+v, err %v", open, err)
	}

	obsA := observeIn(t, s, ownerA, s1.ID)
	obsB := observeIn(t, s, ownerB, s2.ID)
	if o, err := s.Observation(ctx, obsA); err != nil || o.SessionID != s1.ID {
		t.Errorf("A's observation = %+v, err %v", o, err)
	}
	if o, err := s.Observation(ctx, obsB); err != nil || o.SessionID != s2.ID {
		t.Errorf("B's observation = %+v, err %v", o, err)
	}

	// B cannot write into A's session, by observation or by claim.
	if id, err := recordIn(t, s, ownerB, s1.ID); id != "" || !errors.Is(err, ErrNotOwner) {
		t.Errorf("B observed into S1: id=%q err=%v", id, err)
	}
	if _, err := s.AddClaim(ctx, ownerB, s1.ID, ClaimInput{Text: "x", Kind: KindHypothesis}); !errors.Is(err, ErrNotOwner) {
		t.Errorf("B claimed into S1: err = %v", err)
	}
	if _, err := s.CloseSession(ctx, ownerB, s1.ID); !errors.Is(err, ErrNotOwner) {
		t.Errorf("B closed S1: err = %v", err)
	}
	if n := observationCount(t, s, s1.ID); n != 1 {
		t.Errorf("S1 has %d observations, want A's only", n)
	}

	if _, err := s.CloseSession(ctx, ownerA, s1.ID); err != nil {
		t.Fatal(err)
	}
	if sess, err := s.Session(ctx, s2.ID); err != nil || sess.ClosedAt != "" {
		t.Errorf("A closing S1 closed S2: %+v, err %v", sess, err)
	}
	if _, err := s.AddClaim(ctx, ownerB, s2.ID, ClaimInput{Text: "still writing", Kind: KindFact, Supports: []string{obsB}}); err != nil {
		t.Errorf("B can no longer write to S2: %v", err)
	}

	// A new start by A closes nothing of B's.
	startAs(t, s, ownerA, "a again")
	if sess, err := s.Session(ctx, s2.ID); err != nil || sess.ClosedAt != "" {
		t.Errorf("A's new start closed S2: %+v, err %v", sess, err)
	}
}

func TestClaimCitingAnotherOwnersSessionIsRefused(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	s1 := startAs(t, s, ownerA, "a")
	s2 := startAs(t, s, ownerB, "b")
	obsA := observeIn(t, s, ownerA, s1.ID)
	claimA, err := s.AddClaim(ctx, ownerA, s1.ID, ClaimInput{Text: "x", Kind: KindFact, Supports: []string{obsA}})
	if err != nil {
		t.Fatal(err)
	}

	_, err = s.AddClaim(ctx, ownerB, s2.ID, ClaimInput{
		Text:        "y",
		Kind:        KindInference,
		Supports:    []string{obsA},
		DerivesFrom: []string{claimA.ID},
		Anchors:     []AnchorInput{resourceAnchor(obsA)},
	})
	refused(t, err,
		"supports[0]: observation "+obsA+" belongs to session "+s1.ID+", not to this session "+s2.ID,
		"derives_from[0]: claim "+claimA.ID+" belongs to session "+s1.ID,
		"anchors[0]: observation "+obsA+" belongs to session "+s1.ID)

	_, err = s.Retract(ctx, ownerB, s2.ID, claimA.ID, "not mine")
	refused(t, err, "derives_from[0]: claim "+claimA.ID+" belongs to session "+s1.ID)
}

func TestObservationIntoAClosedSessionRecordsNothing(t *testing.T) {
	s := openTest(t)
	sess := startAs(t, s, ownerA, "a")
	if _, err := s.CloseSession(context.Background(), ownerA, sess.ID); err != nil {
		t.Fatal(err)
	}
	if id, err := recordIn(t, s, ownerA, sess.ID); id != "" || !errors.Is(err, ErrSessionClosed) {
		t.Errorf("id=%q err=%v, want nothing recorded and ErrSessionClosed", id, err)
	}
	if n := observationCount(t, s, sess.ID); n != 0 {
		t.Errorf("%d observation(s) in a closed session", n)
	}
}

func TestResumeSession(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	s1 := startAs(t, s, ownerA, "a")

	again, err := s.ResumeSession(ctx, ownerA, "a after reconnecting", s1.ID, false)
	if err != nil || again.ID != s1.ID || again.OwnerLabel != "a after reconnecting" {
		t.Errorf("resuming one's own session: %+v, err %v", again, err)
	}

	if _, err := s.ResumeSession(ctx, ownerB, "b", s1.ID, false); !errors.Is(err, ErrNotOwner) {
		t.Errorf("resuming another owner's session without force: err = %v", err)
	}
	if _, err := s.AddClaim(ctx, ownerA, s1.ID, ClaimInput{Text: "A still holds it", Kind: KindHypothesis}); err != nil {
		t.Errorf("a refused resume changed the owner: %v", err)
	}

	taken, err := s.ResumeSession(ctx, ownerB, "b", s1.ID, true)
	if err != nil || taken.OwnerLabel != "b" {
		t.Fatalf("force: %+v, err %v", taken, err)
	}
	if _, err := s.AddClaim(ctx, ownerA, s1.ID, ClaimInput{Text: "x", Kind: KindHypothesis}); !errors.Is(err, ErrNotOwner) {
		t.Errorf("the former owner still writes: err = %v", err)
	}
	if _, err := s.AddClaim(ctx, ownerB, s1.ID, ClaimInput{Text: "x", Kind: KindHypothesis}); err != nil {
		t.Errorf("the new owner cannot write: %v", err)
	}
	list, err := s.Sessions(ctx)
	if err != nil || len(list) != 1 || list[0].OwnerLabel != "b" || list[0].ClosedAt != "" {
		t.Errorf("sessions = %+v, err %v", list, err)
	}

	if _, err := s.CloseSession(ctx, ownerB, s1.ID); err != nil {
		t.Fatal(err)
	}
	for _, force := range []bool{false, true} {
		if _, err := s.ResumeSession(ctx, ownerB, "b", s1.ID, force); !errors.Is(err, ErrSessionClosed) {
			t.Errorf("resuming a closed session, force=%v: err = %v", force, err)
		}
	}
	if _, err := s.ResumeSession(ctx, ownerA, "a", "nope", true); !errors.Is(err, ErrNotFound) {
		t.Errorf("resuming an unknown session: err = %v", err)
	}
	if _, err := s.ResumeSession(ctx, "", "a", s1.ID, true); err == nil {
		t.Error("a session was resumed without owner")
	}
	// A closed session never changes again, below the API too.
	if _, err := s.db.ExecContext(ctx, `UPDATE sessions SET owner = 'x' WHERE id = ?`, s1.ID); err == nil {
		t.Error("the owner of a closed session was changed")
	}
}

// writeV1 creates a database as a version-1 build left it: the unique index
// on the open session, and one open and one closed session.
func writeV1(t *testing.T, path string) (open, closed string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, stmt := range schemaV1() {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	open, closed = newID(), newID()
	for _, q := range []string{
		`INSERT INTO schema_version (version) VALUES (1)`,
		`INSERT INTO sessions (id, title, created_at, closed_at) VALUES ('` + closed + `', 'old', '2026-01-01T00:00:00.000000000Z', '2026-01-02T00:00:00.000000000Z')`,
		`INSERT INTO sessions (id, title, created_at) VALUES ('` + open + `', 'left open', '2026-01-03T00:00:00.000000000Z')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	return open, closed
}

func TestMigrationFromVersion1(t *testing.T) {
	path := filepath.Join(t.TempDir(), "muninn.db")
	open, closed := writeV1(t, path)

	if _, err := OpenReadOnly(path); err == nil || !strings.Contains(err.Error(), "schema version 1") || !strings.Contains(err.Error(), "migrates it") {
		t.Errorf("read-only open of a version-1 database: err = %v", err)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	ctx := context.Background()

	var version, index int
	if err := s.db.QueryRow(`SELECT version FROM schema_version`).Scan(&version); err != nil || version != SchemaVersion {
		t.Errorf("schema version = %d, err %v", version, err)
	}
	if err := s.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name = 'sessions_one_active'`).Scan(&index); err != nil || index != 0 {
		t.Errorf("sessions_one_active is still there: %d, err %v", index, err)
	}

	active, err := s.ActiveSessions(ctx)
	if err != nil || len(active) != 1 || active[0].ID != open || active[0].OwnerLabel != "" || active[0].owner != "" {
		t.Fatalf("active = %+v, err %v", active, err)
	}
	if sess, err := s.Session(ctx, closed); err != nil || sess.ClosedAt == "" {
		t.Errorf("the closed session = %+v, err %v", sess, err)
	}

	// Not writable until resumed; resumable without force.
	if _, err := s.AddClaim(ctx, ownerA, open, ClaimInput{Text: "x", Kind: KindHypothesis}); !errors.Is(err, ErrNotOwner) {
		t.Errorf("writing to an unowned session: err = %v", err)
	}
	if _, err := s.ResumeSession(ctx, ownerA, "a", open, false); err != nil {
		t.Fatalf("resuming an unowned session: %v", err)
	}
	if _, err := s.AddClaim(ctx, ownerA, open, ClaimInput{Text: "x", Kind: KindHypothesis}); err != nil {
		t.Errorf("writing after resume: %v", err)
	}
	if _, err := s.ResumeSession(ctx, ownerB, "b", closed, true); !errors.Is(err, ErrSessionClosed) {
		t.Errorf("resuming the closed session: err = %v", err)
	}

	// Several sessions can now be open at once.
	startAs(t, s, ownerB, "b")
	if active, err := s.ActiveSessions(ctx); err != nil || len(active) != 2 {
		t.Errorf("active = %+v, err %v", active, err)
	}

	again, err := Open(path)
	if err != nil {
		t.Fatalf("reopening the migrated database: %v", err)
	}
	_ = again.Close()
	ro, err := OpenReadOnly(path)
	if err != nil {
		t.Fatalf("read-only open of the migrated database: %v", err)
	}
	_ = ro.Close()
}
