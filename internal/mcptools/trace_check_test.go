package mcptools

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sebdraven/mcp-drakkar/internal/muninn"
	"github.com/sebdraven/mcp-drakkar/internal/muninn/check"
	_ "modernc.org/sqlite"
)

// observeIn records an observation of a call with no file input, backed by a
// real envelope.json, as owner in session.
func observeIn(t *testing.T, store *muninn.Store, owner, session string) string {
	t.Helper()
	out := t.TempDir()
	env := filepath.Join(out, muninn.EnvelopeFile)
	if err := os.WriteFile(env, []byte(`{"drakkar":{"complete":true}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	id, err := store.RecordObservation(context.Background(), muninn.ObservationInput{
		Owner: owner, SessionID: session, Tool: "drakkar_strings", Argv: []string{"drakkar"}, OutDir: out, EnvelopePath: env,
	})
	if err != nil || id == "" {
		t.Fatalf("observation not recorded: id=%q err=%v", id, err)
	}
	return id
}

func findViolation(rep check.Report, rule string, claims ...string) *check.Violation {
	for i, v := range rep.Violations {
		if v.Rule == rule && slices.Equal(v.Claims, claims) {
			return &rep.Violations[i]
		}
	}
	return nil
}

// A fact stored on a hypothesis before trace_claim refused it is reported, and
// stays as it was.
func TestTraceCheckReportsAPreexistingFactOnAHypothesis(t *testing.T) {
	svc, store, dbPath, cs := traceConnection(t)
	ctx := context.Background()
	sess, _, err := store.StartSession(ctx, svc.MuninnOwner(), "test", "a sample")
	if err != nil {
		t.Fatal(err)
	}
	svc.SetCurrentSession(sess.ID)
	obs := observeIn(t, store, svc.MuninnOwner(), sess.ID)
	h, err := store.AddClaim(ctx, svc.MuninnOwner(), sess.ID, muninn.ClaimInput{Text: "the loader is a dropper", Kind: muninn.KindHypothesis})
	if err != nil {
		t.Fatal(err)
	}

	raw, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	const fact = "00000000-0000-4000-8000-0000000000f1"
	stamp := time.Now().UTC().Format("2006-01-02T15:04:05.000000000Z")
	for _, stmt := range []struct {
		q    string
		args []any
	}{
		{`INSERT INTO claims (id, session_id, created_at, text, kind, confidence) VALUES (?, ?, ?, 'it drops a payload', 'fact', '')`, []any{fact, sess.ID, stamp}},
		{`INSERT INTO claim_supports (claim_id, position, observation_id) VALUES (?, 0, ?)`, []any{fact, obs}},
		{`INSERT INTO claim_derivations (claim_id, position, derives_from) VALUES (?, 0, ?)`, []any{fact, h.ID}},
	} {
		if _, err := raw.ExecContext(ctx, stmt.q, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}

	var rep check.Report
	res := callTool(t, cs, "trace_check", map[string]any{}, &rep)
	if res.IsError || rep.SessionID != sess.ID {
		t.Fatalf("trace_check: %s %+v", errorText(res), rep)
	}
	v := findViolation(rep, "R3", fact, h.ID)
	if v == nil || v.Severity != check.Error || !slices.Equal(v.Witness, []string{fact, h.ID}) {
		t.Fatalf("R3 not reported on %s and %s: %+v", fact, h.ID, rep.Violations)
	}
	if rep.Counts.Errors != 1 {
		t.Errorf("counts = %+v", rep.Counts)
	}

	g, err := store.Graph(ctx, sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range g.Claims {
		if c.ID == fact && (c.Kind != muninn.KindFact || !slices.Equal(c.DerivesFrom, []string{h.ID}) || c.Status != muninn.StatusActive) {
			t.Errorf("the stored fact changed: %+v", c)
		}
	}
}

func TestTraceCheckTakesSessionOrSessionID(t *testing.T) {
	svc, store, _, cs := traceConnection(t)
	ctx := context.Background()
	checked, _, err := store.StartSession(ctx, "another-process", "other", "checked")
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.AddClaim(ctx, "another-process", checked.ID, muninn.ClaimInput{Text: "a dropper", Kind: muninn.KindHypothesis})
	if err != nil {
		t.Fatal(err)
	}
	c, err := store.AddClaim(ctx, "another-process", checked.ID, muninn.ClaimInput{Text: "it is a dropper", Kind: muninn.KindConclusion, DerivesFrom: []string{h.ID}})
	if err != nil {
		t.Fatal(err)
	}
	current, _, err := store.StartSession(ctx, svc.MuninnOwner(), "test", "current")
	if err != nil {
		t.Fatal(err)
	}
	svc.SetCurrentSession(current.ID)

	for name, tc := range map[string]struct {
		args  map[string]any
		want  string
		total int
	}{
		"session":    {map[string]any{"session": checked.ID}, checked.ID, 2},
		"session_id": {map[string]any{"session_id": checked.ID}, checked.ID, 2},
		"neither":    {map[string]any{}, current.ID, 0},
	} {
		var rep check.Report
		res := callTool(t, cs, "trace_check", tc.args, &rep)
		if res.IsError || rep.SessionID != tc.want || rep.Total != tc.total {
			t.Errorf("%s: %s %+v, want session %s with %d violations", name, errorText(res), rep, tc.want, tc.total)
		}
	}

	var rep check.Report
	callTool(t, cs, "trace_check", map[string]any{"session": checked.ID, "max_rows": 1}, &rep)
	if len(rep.Violations) != 1 || !rep.Truncated || rep.Total != 2 || !strings.Contains(rep.Note, "1 of 2 violations returned") {
		t.Errorf("max_rows 1: %+v", rep)
	}
	if findViolation(rep, "R2", c.ID) == nil {
		t.Errorf("max_rows 1 kept %+v, want the R2 warning first of the two", rep.Violations)
	}

	res := callTool(t, cs, "trace_check", map[string]any{"session": checked.ID, "session_id": current.ID}, nil)
	if msg := errorText(res); !strings.Contains(msg, checked.ID) || !strings.Contains(msg, current.ID) {
		t.Errorf("both different: %+v", res)
	}
}

func TestTraceCheckDescriptionStatesEveryRule(t *testing.T) {
	tool := listTools(t, connect(t))["trace_check"]
	if tool == nil {
		t.Fatal("trace_check is not registered")
	}
	for _, r := range check.Rules {
		if !strings.Contains(tool.Description, r.ID+" "+r.Name+" (") || !strings.Contains(tool.Description, r.Summary) {
			t.Errorf("the description does not state %s: %s", r.ID, r.Summary)
		}
	}
	for _, want := range []string{"refused by trace_claim", "A warning is not a fault in itself: an open hypothesis is legitimate", "before trace_session_close"} {
		if !strings.Contains(tool.Description, want) {
			t.Errorf("the description does not say %q", want)
		}
	}
}
