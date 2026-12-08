package muninn

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestFactDerivingFromAHypothesisIsRefused(t *testing.T) {
	s := openTest(t)
	start(t, s, "a")
	obs := observe(t, s)
	h := claim(t, s, ClaimInput{Text: "the loader is a dropper", Kind: KindHypothesis})

	_, err := s.AddClaim(context.Background(), testOwner, sessionOf(s), ClaimInput{Text: "it drops a payload", Kind: KindFact, Supports: []string{obs}, DerivesFrom: []string{h.ID}})
	refused(t, err, "derives_from[0]: claim "+h.ID+" is a hypothesis", "(R3)")
}

func TestWhatMayDeriveFromWhat(t *testing.T) {
	s := openTest(t)
	start(t, s, "a")
	obs := observe(t, s)
	base := claim(t, s, ClaimInput{Text: "the APK requests SEND_SMS", Kind: KindFact, Supports: []string{obs}})
	h := claim(t, s, ClaimInput{Text: "it sends premium SMS", Kind: KindHypothesis})

	claim(t, s, ClaimInput{Text: "fact on a fact", Kind: KindFact, Supports: []string{obs}, DerivesFrom: []string{base.ID}})
	claim(t, s, ClaimInput{Text: "inference on a hypothesis", Kind: KindInference, DerivesFrom: []string{h.ID}})
	if _, err := s.Retract(context.Background(), testOwner, sessionOf(s), h.ID, "no SMS API is reached"); err != nil {
		t.Errorf("retracting a hypothesis: %v", err)
	}
}

// With the store's own clock only clock skew, or imported data, cites the future.
func TestCitingSomethingCreatedLaterIsRefused(t *testing.T) {
	s := openTest(t)
	start(t, s, "a")
	obs := observe(t, s)
	h := claim(t, s, ClaimInput{Text: "later", Kind: KindHypothesis})
	s.now = func() time.Time { return time.Now().Add(-time.Hour) }
	defer func() { s.now = time.Now }()

	_, err := s.AddClaim(context.Background(), testOwner, sessionOf(s), ClaimInput{Text: "x", Kind: KindFact, Supports: []string{obs}})
	refused(t, err, "supports[0]: observation "+obs+" was created at", "(R5)")
	_, err = s.AddClaim(context.Background(), testOwner, sessionOf(s), ClaimInput{Text: "y", Kind: KindInference, DerivesFrom: []string{h.ID}})
	refused(t, err, "derives_from[0]: claim "+h.ID+" was created at", "(R5)")
}

// A fresh id cannot close a cycle through AddClaim; the assertion is checked
// against a claim written directly, then cited back.
func TestDerivationClosingACycleIsRefused(t *testing.T) {
	s := openTest(t)
	sess := start(t, s, "a")
	ctx := context.Background()
	const x = "00000000-0000-4000-8000-00000000000a"
	if _, err := s.db.ExecContext(ctx, `INSERT INTO claims (id, session_id, created_at, text, kind, confidence) VALUES (?, ?, ?, 'x', 'hypothesis', '')`, x, sess.ID, s.stamp()); err != nil {
		t.Fatal(err)
	}
	y := claim(t, s, ClaimInput{Text: "y", Kind: KindInference, DerivesFrom: []string{x}})
	z := claim(t, s, ClaimInput{Text: "z", Kind: KindInference, DerivesFrom: []string{y.ID}})

	var v []string
	add := func(format string, a ...any) { v = append(v, fmt.Sprintf(format, a...)) }
	if err := checkGraphRules(ctx, s.db, sess.ID, x, s.stamp(), ClaimInput{Kind: KindInference, DerivesFrom: []string{z.ID}}, add); err != nil {
		t.Fatal(err)
	}
	if len(v) != 1 || !strings.Contains(v[0], "derives_from[0]: claim "+z.ID+" derives from this claim "+x) || !strings.Contains(v[0], "(R1)") {
		t.Errorf("violations = %q", v)
	}

	v = nil
	if err := checkGraphRules(ctx, s.db, sess.ID, newID(), s.stamp(), ClaimInput{Kind: KindInference, DerivesFrom: []string{z.ID}}, add); err != nil || len(v) != 0 {
		t.Errorf("a fresh claim citing z: err=%v violations=%q", err, v)
	}
}
