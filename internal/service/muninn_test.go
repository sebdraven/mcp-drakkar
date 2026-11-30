package service

import (
	"context"
	"encoding/json"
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

func TestDoRecordsAnObservationInTheActiveSession(t *testing.T) {
	stubDrakkar(t, tsvOneRow)
	s, store, base := muninnService(t)
	ctx := context.Background()
	sess, _, err := store.StartSession(ctx, "strings of a.apk")
	if err != nil {
		t.Fatal(err)
	}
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
	if _, _, err := store.StartSession(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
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
	if _, _, err := store.StartSession(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(base, "out")
	info := startStrings(t, s, ctx, base, out)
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
