package service

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sebdraven/mcp-drakkar/internal/muninn"
)

const tsvOneRow = "printf 'sample\\tmotif\\tvalue\\na\\tb\\tc\\n'\n"

func muninnService(t *testing.T) (*Service, *muninn.Store, string) {
	t.Helper()
	s, base := testService(t)
	store, err := muninn.Open(filepath.Join(t.TempDir(), "muninn.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	s.UseMuninn(store)
	if err := os.WriteFile(filepath.Join(base, "a.apk"), []byte("not really an apk"), 0o644); err != nil {
		t.Fatal(err)
	}
	return s, store, base
}

// startSession opens a session for s's process and makes it current, as
// trace_session_start does.
func startSession(t *testing.T, s *Service, store *muninn.Store, title string) *muninn.Session {
	t.Helper()
	sess, _, err := store.StartSession(context.Background(), s.MuninnOwner(), s.MuninnOwnerLabel("test"), title)
	if err != nil {
		t.Fatal(err)
	}
	s.SetCurrentSession(sess.ID)
	return sess
}

func mentionsMuninn(env *Envelope) bool {
	return strings.Contains(strings.Join(env.Notes, " "), "Muninn")
}

func TestDoWithoutMuninnIsUnchanged(t *testing.T) {
	stubDrakkar(t, tsvOneRow)
	s, base := testService(t)
	out := filepath.Join(base, "out")

	env, err := s.Do(context.Background(), Call{Tool: "drakkar_strings"}, stringsCall(s, base, out))
	if err != nil {
		t.Fatal(err)
	}
	if s.Muninn() != nil || env.ObservationID != "" || mentionsMuninn(env) {
		t.Errorf("observation_id=%q notes=%v", env.ObservationID, env.Notes)
	}
	if _, err := readEnvelope(out); err != nil {
		t.Errorf("envelope.json: %v", err)
	}
}

func TestDoRecordsAnObservationInTheCurrentSession(t *testing.T) {
	stubDrakkar(t, tsvOneRow)
	s, store, base := muninnService(t)
	ctx := context.Background()
	sess := startSession(t, s, store, "strings of a.apk")
	out := filepath.Join(base, "out")

	env, err := s.Do(ctx, Call{Tool: "drakkar_strings"}, stringsCall(s, base, out))
	if err != nil {
		t.Fatal(err)
	}
	if env.ObservationID == "" || mentionsMuninn(env) {
		t.Fatalf("observation_id=%q notes=%v", env.ObservationID, env.Notes)
	}

	o, err := store.Observation(ctx, env.ObservationID)
	if err != nil {
		t.Fatal(err)
	}
	if o.SessionID != sess.ID || o.Tool != "drakkar_strings" || o.OutDir != out || !o.Complete || o.ExitCode != 0 {
		t.Errorf("observation = %+v", o)
	}
	if strings.Join(o.Argv, "\x00") != strings.Join(env.Drakkar.Argv, "\x00") || o.DrakkarVersion != env.Drakkar.Version || o.ServerVersion != env.Drakkar.Server {
		t.Errorf("observation argv/versions = %v %q %q, envelope %v %q %q", o.Argv, o.DrakkarVersion, o.ServerVersion, env.Drakkar.Argv, env.Drakkar.Version, env.Drakkar.Server)
	}
	apk := filepath.Join(base, "a.apk")
	apkSum, err := muninn.HashFile(apk)
	if err != nil {
		t.Fatal(err)
	}
	if len(o.Inputs) != 1 || o.Inputs[0].Path != apk || o.Inputs[0].SHA256 != apkSum {
		t.Errorf("inputs = %+v, want %s hashed", o.Inputs, apk)
	}
	envSum, err := muninn.HashFile(filepath.Join(out, envelopeFile))
	if err != nil {
		t.Fatal(err)
	}
	if o.EnvelopeSHA256 != envSum {
		t.Errorf("envelope_sha256 = %s, the file hashes to %s", o.EnvelopeSHA256, envSum)
	}

	raw, err := os.ReadFile(filepath.Join(out, envelopeFile))
	if err != nil {
		t.Fatal(err)
	}
	var disk map[string]any
	if err := json.Unmarshal(raw, &disk); err != nil {
		t.Fatal(err)
	}
	if _, ok := disk["observation_id"]; ok {
		t.Error("envelope.json carries the observation_id, so its hash cannot be the recorded one")
	}

	d, err := store.ObservationDetail(ctx, env.ObservationID)
	if err != nil || d.Integrity != muninn.IntegrityOK {
		t.Errorf("integrity = %+v, err %v", d, err)
	}
}

func TestDoWithoutActiveSessionRecordsNothing(t *testing.T) {
	stubDrakkar(t, tsvOneRow)
	s, store, base := muninnService(t)
	env, err := s.Do(context.Background(), Call{Tool: "drakkar_strings"}, stringsCall(s, base, filepath.Join(base, "out")))
	if err != nil {
		t.Fatal(err)
	}
	if env.ObservationID != "" || mentionsMuninn(env) {
		t.Errorf("observation_id=%q notes=%v", env.ObservationID, env.Notes)
	}
	list, err := store.Sessions(context.Background())
	if err != nil || len(list) != 0 {
		t.Errorf("sessions = %+v, err %v", list, err)
	}
}

func TestMuninnFailureOnlyAddsANote(t *testing.T) {
	stubDrakkar(t, tsvOneRow)
	s, store, base := muninnService(t)
	startSession(t, s, store, "a")
	_ = store.Close()

	env, err := s.Do(context.Background(), Call{Tool: "drakkar_strings"}, stringsCall(s, base, filepath.Join(base, "out")))
	if err != nil {
		t.Fatalf("a Muninn failure failed the call: %v", err)
	}
	if env.ObservationID != "" || !mentionsMuninn(env) || !env.Drakkar.Complete {
		t.Errorf("observation_id=%q complete=%v notes=%v", env.ObservationID, env.Drakkar.Complete, env.Notes)
	}
}

func TestBackgroundJobCarriesItsObservationID(t *testing.T) {
	stubDrakkar(t, tsvOneRow)
	s, store, base := muninnService(t)
	stopJobs(t, s)
	ctx := context.Background()
	sess := startSession(t, s, store, "a")
	out := filepath.Join(base, "out")
	info := startStrings(t, s, ctx, base, out)
	if info.SessionID != sess.ID || readJobFile(t, out).SessionID != sess.ID {
		t.Errorf("the job did not capture its session: %+v", info)
	}
	st := waitState(t, s, info.JobID, JobDone)
	if st.Envelope == nil || st.Envelope.ObservationID == "" {
		t.Fatalf("job status = %+v", st)
	}
	o, err := store.Observation(ctx, st.Envelope.ObservationID)
	if err != nil {
		t.Fatal(err)
	}
	if o.JobID != info.JobID || o.Tool != "drakkar_strings" {
		t.Errorf("observation = %+v, want job %s", o, info.JobID)
	}
}

// gatedStrings is a drakkar stub that waits for the returned gate file, so
// that a test can act while a job is running.
func gatedStrings(t *testing.T, base string) string {
	t.Helper()
	gate := filepath.Join(base, "gate")
	stubDrakkar(t, fmt.Sprintf("while [ ! -f %q ]; do sleep 0.05; done\nprintf 'sample\\tmotif\\tvalue\\na\\tb\\tc\\n'\n", gate))
	return gate
}

func openGate(t *testing.T, gate string) {
	t.Helper()
	if err := os.WriteFile(gate, nil, 0o644); err != nil {
		t.Fatal(err)
	}
}

func observationsOf(t *testing.T, store *muninn.Store, session string) []muninn.Observation {
	t.Helper()
	ex, err := store.Export(context.Background(), session, muninn.ExporterServer)
	if err != nil {
		t.Fatal(err)
	}
	return ex.Observations
}

// The current session changes while the job runs; the job is recorded in the
// one it started in.
func TestBackgroundJobIsRecordedInTheSessionItStartedIn(t *testing.T) {
	s, store, base := muninnService(t)
	gate := gatedStrings(t, base)
	stopJobs(t, s)
	ctx := context.Background()
	s1 := startSession(t, s, store, "s1")
	info := startStrings(t, s, ctx, base, filepath.Join(base, "out"))
	waitState(t, s, info.JobID, JobRunning)

	// Another process's open session becomes this process's current one; S1
	// stays open.
	other, _, err := store.StartSession(ctx, "another-process", "other", "s2")
	if err != nil {
		t.Fatal(err)
	}
	s2, err := store.ResumeSession(ctx, s.MuninnOwner(), s.MuninnOwnerLabel("test"), other.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	s.SetCurrentSession(s2.ID)

	openGate(t, gate)
	st := waitState(t, s, info.JobID, JobDone)
	if st.Envelope == nil || st.Envelope.ObservationID == "" {
		t.Fatalf("job status = %+v", st)
	}
	o, err := store.Observation(ctx, st.Envelope.ObservationID)
	if err != nil || o.SessionID != s1.ID || o.JobID != info.JobID {
		t.Errorf("observation = %+v, err %v; want it in %s", o, err, s1.ID)
	}
	if got := observationsOf(t, store, s2.ID); len(got) != 0 {
		t.Errorf("the job was recorded in the current session: %+v", got)
	}
}

func TestBackgroundJobStartedWithoutSessionRecordsNothing(t *testing.T) {
	s, store, base := muninnService(t)
	gate := gatedStrings(t, base)
	stopJobs(t, s)
	info := startStrings(t, s, context.Background(), base, filepath.Join(base, "out"))
	if info.SessionID != "" {
		t.Errorf("session_id = %q", info.SessionID)
	}
	waitState(t, s, info.JobID, JobRunning)
	sess := startSession(t, s, store, "opened while the job runs")

	openGate(t, gate)
	st := waitState(t, s, info.JobID, JobDone)
	if st.Envelope == nil || st.Envelope.ObservationID != "" || mentionsMuninn(st.Envelope) {
		t.Errorf("envelope = %+v", st.Envelope)
	}
	if got := observationsOf(t, store, sess.ID); len(got) != 0 {
		t.Errorf("the job was recorded in a session opened after it started: %+v", got)
	}
}

// trace_session_start closes this process's previous session, the one a
// running job was started in.
func TestBackgroundJobWhoseSessionClosedRecordsNothing(t *testing.T) {
	s, store, base := muninnService(t)
	gate := gatedStrings(t, base)
	stopJobs(t, s)
	s1 := startSession(t, s, store, "s1")
	info := startStrings(t, s, context.Background(), base, filepath.Join(base, "out"))
	waitState(t, s, info.JobID, JobRunning)
	s2 := startSession(t, s, store, "s2")

	openGate(t, gate)
	st := waitState(t, s, info.JobID, JobDone)
	if st.Envelope == nil || st.Envelope.ObservationID != "" {
		t.Fatalf("envelope = %+v", st.Envelope)
	}
	if notes := strings.Join(st.Envelope.Notes, "\n"); !strings.Contains(notes, "the session it was started in was closed before the job ended") {
		t.Errorf("notes = %q", st.Envelope.Notes)
	}
	for _, id := range []string{s1.ID, s2.ID} {
		if got := observationsOf(t, store, id); len(got) != 0 {
			t.Errorf("session %s has %d observation(s)", id, len(got))
		}
	}
}

// Two server processes on one database: each records into its own session,
// and neither's session start or close touches the other's.
func TestTwoProcessesRecordIntoTheirOwnSessions(t *testing.T) {
	stubDrakkar(t, tsvOneRow)
	a, storeA, base := muninnService(t)
	storeB, err := muninn.Open(storeA.Path())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = storeB.Close() })
	b := New(DefaultTimeouts())
	b.UseMuninn(storeB)
	if a.MuninnOwner() == b.MuninnOwner() || a.MuninnOwner() == "" {
		t.Fatalf("owners %q and %q", a.MuninnOwner(), b.MuninnOwner())
	}
	ctx := context.Background()
	sa := startSession(t, a, storeA, "a")
	sb := startSession(t, b, storeB, "b")

	envA, err := a.Do(ctx, Call{Tool: "drakkar_strings"}, stringsCall(a, base, filepath.Join(base, "out-a")))
	if err != nil {
		t.Fatal(err)
	}
	envB, err := b.Do(ctx, Call{Tool: "drakkar_strings"}, stringsCall(b, base, filepath.Join(base, "out-b")))
	if err != nil {
		t.Fatal(err)
	}
	if o, err := storeA.Observation(ctx, envA.ObservationID); err != nil || o.SessionID != sa.ID {
		t.Errorf("A's observation = %+v, err %v", o, err)
	}
	if o, err := storeA.Observation(ctx, envB.ObservationID); err != nil || o.SessionID != sb.ID {
		t.Errorf("B's observation = %+v, err %v", o, err)
	}

	if _, err := storeA.CloseSession(ctx, a.MuninnOwner(), sa.ID); err != nil {
		t.Fatal(err)
	}
	a.ClearCurrentSession(sa.ID)
	if sess, err := storeA.Session(ctx, sb.ID); err != nil || sess.ClosedAt != "" {
		t.Errorf("A's close touched B's session: %+v, err %v", sess, err)
	}
	envB, err = b.Do(ctx, Call{Tool: "drakkar_strings"}, stringsCall(b, base, filepath.Join(base, "out-b2")))
	if err != nil || envB.ObservationID == "" {
		t.Errorf("B no longer records: %+v, err %v", envB, err)
	}
	envA, err = a.Do(ctx, Call{Tool: "drakkar_strings"}, stringsCall(a, base, filepath.Join(base, "out-a2")))
	if err != nil || envA.ObservationID != "" {
		t.Errorf("A records with no session: %+v, err %v", envA, err)
	}
}
