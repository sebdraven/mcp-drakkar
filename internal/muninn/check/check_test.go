package check

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sebdraven/mcp-drakkar/internal/muninn"
)

// fixture builds a session graph in creation order, one second per row.
type fixture struct {
	g         muninn.Graph
	integrity map[string]string
	clock     time.Time
}

func newFixture() *fixture {
	return &fixture{integrity: map[string]string{}, clock: time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)}
}

func (f *fixture) stamp() string {
	f.clock = f.clock.Add(time.Second)
	return f.clock.Format("2006-01-02T15:04:05.000000000Z")
}

func (f *fixture) obs(id string) string {
	f.g.Observations = append(f.g.Observations, muninn.Observation{ID: id, CreatedAt: f.stamp()})
	return id
}

func (f *fixture) claim(id, kind, confidence string, supports, derives []string) string {
	f.g.Claims = append(f.g.Claims, muninn.Claim{
		ID: id, CreatedAt: f.stamp(), Text: id, Kind: kind, Confidence: confidence,
		Supports: append([]string{}, supports...), DerivesFrom: append([]string{}, derives...), Status: muninn.StatusActive,
	})
	return id
}

func (f *fixture) fact(id string, supports ...string) string {
	return f.claim(id, muninn.KindFact, "", supports, nil)
}

func (f *fixture) hypothesis(id string, derives ...string) string {
	return f.claim(id, muninn.KindHypothesis, "", nil, derives)
}

func (f *fixture) inference(id string, derives ...string) string {
	return f.claim(id, muninn.KindInference, "", nil, derives)
}

func (f *fixture) conclusion(id string, derives ...string) string {
	return f.claim(id, muninn.KindConclusion, "", nil, derives)
}

// retract records a retraction of target, which the store would then read as retracted.
func (f *fixture) retract(id, target string) {
	f.claim(id, muninn.KindRetraction, "", nil, []string{target})
	for i := range f.g.Claims {
		if f.g.Claims[i].ID == target {
			f.g.Claims[i].Status, f.g.Claims[i].RetractedBy = muninn.StatusRetracted, id
		}
	}
}

func (f *fixture) set(id string, edit func(c *muninn.Claim)) {
	for i := range f.g.Claims {
		if f.g.Claims[i].ID == id {
			edit(&f.g.Claims[i])
		}
	}
}

func (f *fixture) triple(claim, s, p, o string) {
	f.g.Triples = append(f.g.Triples, muninn.Triple{ClaimID: claim, TripleInput: muninn.TripleInput{Subject: s, Predicate: p, Object: o}})
}

func (f *fixture) run() *Report { return Evaluate("s", &f.g, f.integrity) }

func ids(s ...string) []string { return s }

func of(rep *Report, rule string) []Violation {
	var out []Violation
	for _, v := range rep.Violations {
		if v.Rule == rule {
			out = append(out, v)
		}
	}
	return out
}

// want returns the violation of rule whose claims are exactly claims.
func want(t *testing.T, rep *Report, rule string, claims ...string) Violation {
	t.Helper()
	for _, v := range of(rep, rule) {
		if slices.Equal(v.Claims, claims) {
			return v
		}
	}
	t.Fatalf("no %s violation on %v; got %+v", rule, claims, rep.Violations)
	return Violation{}
}

func none(t *testing.T, rep *Report, rule string) {
	t.Helper()
	if vs := of(rep, rule); len(vs) > 0 {
		t.Errorf("unexpected %s violations: %+v", rule, vs)
	}
}

func witness(t *testing.T, v Violation, is string, w ...string) {
	t.Helper()
	if v.WitnessIs != is || !slices.Equal(v.Witness, w) {
		t.Errorf("%s: witness %s %v, want %s %v", v.Rule, v.WitnessIs, v.Witness, is, w)
	}
}

func TestR1Cycle(t *testing.T) {
	f := newFixture()
	o := f.obs("o")
	f.claim("a", muninn.KindInference, "", ids(o), ids("b"))
	f.inference("b", "a")
	rep := f.run()
	v := want(t, rep, "R1", "a", "b")
	witness(t, v, WitnessCycle, "a", "b", "a")
	if v.Severity != Error || len(of(rep, "R1")) != 1 {
		t.Errorf("R1 = %+v", of(rep, "R1"))
	}

	f = newFixture()
	o = f.obs("o")
	f.fact("a", o)
	f.inference("b", "a")
	f.conclusion("c", "b", "a")
	none(t, f.run(), "R1")
}

func TestR2Grounded(t *testing.T) {
	f := newFixture()
	o := f.obs("o")
	h := f.hypothesis("h")
	i := f.inference("i", h)
	c := f.conclusion("c", i)
	f.claim("i2", muninn.KindInference, "", ids(o), nil)
	g := f.fact("g", o)
	f.conclusion("c2", g)
	f.inference("gone", h)
	f.retract("r", "gone")
	rep := f.run()

	witness(t, want(t, rep, "R2", i), WitnessReached, h)
	witness(t, want(t, rep, "R2", c), WitnessReached, i, h)
	if n := len(of(rep, "R2")); n != 2 {
		t.Errorf("R2 reports %d violations, want 2 (i and c): %+v", n, of(rep, "R2"))
	}
	if v := want(t, rep, "R2", i); v.Severity != Warning {
		t.Errorf("R2 severity = %s", v.Severity)
	}
}

func TestR3FactFromHypothesis(t *testing.T) {
	f := newFixture()
	o := f.obs("o")
	h := f.hypothesis("h")
	f.claim("f", muninn.KindFact, "", ids(o), ids(h))
	rep := f.run()
	v := want(t, rep, "R3", "f", h)
	witness(t, v, WitnessPath, "f", h)
	if v.Severity != Error {
		t.Errorf("R3 severity = %s", v.Severity)
	}
	none(t, rep, "R3b")

	f = newFixture()
	o = f.obs("o")
	base := f.fact("base", o)
	h = f.hypothesis("h")
	f.claim("f", muninn.KindFact, "", ids(o), ids(base))
	f.inference("i", h)
	none(t, f.run(), "R3")
}

func TestR3bFactReachesAHypothesisTransitively(t *testing.T) {
	f := newFixture()
	o := f.obs("o")
	h := f.hypothesis("h")
	i := f.inference("i", h)
	f.claim("f", muninn.KindFact, "", ids(o), ids(i))
	rep := f.run()
	witness(t, want(t, rep, "R3b", "f", h), WitnessPath, "f", i, h)
	none(t, rep, "R3")

	f = newFixture()
	o = f.obs("o")
	g := f.fact("g", o)
	i = f.inference("i", g)
	f.claim("f", muninn.KindFact, "", ids(o), ids(i))
	none(t, f.run(), "R3b")
}

func TestR3cConclusionRestingOnlyOnHypotheses(t *testing.T) {
	f := newFixture()
	o := f.obs("o")
	h := f.claim("h", muninn.KindHypothesis, "", ids(o), nil)
	f.conclusion("c", h)
	h2 := f.hypothesis("h2")
	f.conclusion("c2", h2)
	rep := f.run()

	v := want(t, rep, "R3c", "c", h)
	witness(t, v, WitnessPath, "c", h, o)
	if !slices.Equal(v.Observations, ids(o)) {
		t.Errorf("R3c observations = %v", v.Observations)
	}
	witness(t, want(t, rep, "R3c", "c2", h2), WitnessPath, "c2", h2)
	if len(of(rep, "R2")) != 1 {
		t.Errorf("only c2 is ungrounded: %+v", of(rep, "R2"))
	}

	f = newFixture()
	o = f.obs("o")
	h = f.claim("h", muninn.KindHypothesis, "", ids(o), nil)
	g := f.fact("g", o)
	f.conclusion("c", h, g)
	f.claim("c2", muninn.KindConclusion, "", ids(o), nil)
	none(t, f.run(), "R3c")
}

func TestR4RetractedDependencyThroughTwoHops(t *testing.T) {
	f := newFixture()
	o := f.obs("o")
	r := f.fact("r", o)
	b := f.inference("b", r)
	a := f.conclusion("a", b)
	f.retract("x", r)
	rep := f.run()
	witness(t, want(t, rep, "R4", a, r), WitnessPath, a, b, r)
	witness(t, want(t, rep, "R4", b, r), WitnessPath, b, r)
	if n := len(of(rep, "R4")); n != 2 {
		t.Errorf("R4 reports %d violations, want 2: %+v", n, of(rep, "R4"))
	}

	f = newFixture()
	o = f.obs("o")
	r = f.fact("r", o)
	b = f.inference("b", r)
	f.conclusion("a", b)
	none(t, f.run(), "R4")

	// A retracted claim on a retracted base is not reported.
	f = newFixture()
	o = f.obs("o")
	r = f.fact("r", o)
	b = f.inference("b", r)
	f.retract("x", r)
	f.retract("y", b)
	none(t, f.run(), "R4")
}

func TestR5TimeOrder(t *testing.T) {
	f := newFixture()
	o := f.obs("o")
	f.fact("f", o)
	h := f.hypothesis("h")
	f.inference("i", h)
	f.set("f", func(c *muninn.Claim) { c.CreatedAt = "2026-12-08T09:00:00.000000000Z" })
	f.set("i", func(c *muninn.Claim) { c.CreatedAt = "2026-12-08T09:00:01.000000000Z" })
	rep := f.run()
	v := want(t, rep, "R5", "f")
	witness(t, v, WitnessPath, "f", o)
	if !slices.Equal(v.Observations, ids(o)) || v.Severity != Error {
		t.Errorf("R5 = %+v", v)
	}
	witness(t, want(t, rep, "R5", "i", h), WitnessPath, "i", h)

	f = newFixture()
	o = f.obs("o")
	g := f.fact("g", o)
	f.inference("i", g)
	none(t, f.run(), "R5")
}

func TestR6Confidence(t *testing.T) {
	f := newFixture()
	o := f.obs("o")
	l1 := f.claim("l1", muninn.KindHypothesis, "low", nil, nil)
	l2 := f.claim("l2", muninn.KindHypothesis, "low", nil, nil)
	f.claim("i", muninn.KindInference, "high", nil, ids(l1, l2))
	u := f.hypothesis("u")
	f.claim("c", muninn.KindConclusion, "high", nil, ids(u))
	m := f.claim("m", muninn.KindInference, "medium", ids(o), nil)
	f.claim("i2", muninn.KindInference, "high", ids(o), nil)
	f.claim("i3", muninn.KindInference, "high", nil, ids(m, l1))
	f.claim("i4", muninn.KindInference, "medium", nil, ids(l1))
	f.claim("gone", muninn.KindInference, "high", nil, ids(l1))
	f.retract("r", "gone")
	rep := f.run()

	v := want(t, rep, "R6", "i", l1, l2)
	witness(t, v, WitnessBases, l1, l2)
	if !strings.Contains(v.Message, "every base is a claim of confidence low") {
		t.Errorf("R6 message = %q", v.Message)
	}
	v = want(t, rep, "R6", "c", u)
	if !strings.Contains(v.Message, "no base is an observation or a claim of confidence medium or high") {
		t.Errorf("R6 message = %q", v.Message)
	}
	if n := len(of(rep, "R6")); n != 2 {
		t.Errorf("R6 reports %d violations, want 2 (i and c): %+v", n, of(rep, "R6"))
	}
}

func TestR7FunctionalTriples(t *testing.T) {
	f := newFixture()
	o := f.obs("o")
	a := f.fact("a", o)
	b := f.fact("b", o)
	c := f.fact("c", o)
	d := f.fact("d", o)
	e := f.fact("e", o)
	g := f.fact("g", o)
	f.triple(a, "app", "signed_by", "CN=A")
	f.triple(b, "app", "signed_by", "CN=B")
	f.triple(c, "app", "calls", "x")
	f.triple(d, "app", "calls", "y")
	f.triple(e, "app", "hosted_on", "h1")
	f.triple(g, "app", "hosted_on", "h1")
	rep := f.run()
	witness(t, want(t, rep, "R7", a, b), WitnessClaims, a, b)
	if n := len(of(rep, "R7")); n != 1 {
		t.Errorf("calls is not functional and hosted_on agrees: %+v", of(rep, "R7"))
	}

	f = newFixture()
	o = f.obs("o")
	a = f.fact("a", o)
	b = f.fact("b", o)
	f.triple(a, "app", "first_version_with", "1.0")
	f.triple(b, "app", "first_version_with", "2.0")
	f.retract("r", b)
	none(t, f.run(), "R7")
}

func TestR8Integrity(t *testing.T) {
	f := newFixture()
	ok := f.obs("ok")
	missing := f.obs("missing")
	mismatch := f.obs("mismatch")
	f.integrity = map[string]string{ok: muninn.IntegrityOK, missing: muninn.IntegrityMissing, mismatch: muninn.IntegrityMismatch}
	f.fact("a", ok)
	f.fact("b", missing)
	f.fact("c", mismatch)
	f.fact("d", mismatch)
	f.retract("r", "d")
	rep := f.run()
	witness(t, want(t, rep, "R8", "b"), WitnessPath, "b", missing)
	witness(t, want(t, rep, "R8", "c"), WitnessPath, "c", mismatch)
	if n := len(of(rep, "R8")); n != 2 {
		t.Errorf("R8 reports %d violations, want 2: %+v", n, of(rep, "R8"))
	}
}

func TestRetractionsAreExemptFromR2R3AndR6(t *testing.T) {
	f := newFixture()
	h := f.hypothesis("h")
	f.retract("r", h)
	rep := f.run()
	if rep.Total != 0 {
		t.Errorf("a retraction of a hypothesis is reported: %+v", rep.Violations)
	}
}

func TestCountsAreExactAndErrorsComeFirst(t *testing.T) {
	f := newFixture()
	h := f.hypothesis("h")
	for _, id := range []string{"i1", "i2", "i3"} {
		f.inference(id, h)
	}
	// a cites b, created after it: R1 and R5, then R2 for a and b.
	f.inference("a", "b")
	f.inference("b", "a")
	rep := f.run()

	var rules []string
	for _, v := range rep.Violations {
		rules = append(rules, v.Rule)
	}
	if !slices.Equal(rules, ids("R1", "R5", "R2", "R2", "R2", "R2", "R2")) {
		t.Errorf("violations in order %v, want the errors R1 and R5 first", rules)
	}
	if rep.Counts.Errors != 2 || rep.Counts.Warnings != 5 || rep.Total != 7 || rep.Returned != 7 || rep.Truncated {
		t.Errorf("report = %+v", rep)
	}
	if len(rep.Counts.ByRule) != len(Rules) {
		t.Errorf("by_rule has %d rows, want one per rule", len(rep.Counts.ByRule))
	}

	cut := rep.Cut(2)
	if len(cut.Violations) != 2 || cut.Returned != 2 || !cut.Truncated || cut.Total != 7 || cut.Counts.Warnings != 5 {
		t.Errorf("cut = %+v", cut)
	}
	if !strings.Contains(cut.Note, "2 of 7 violations returned") {
		t.Errorf("note = %q", cut.Note)
	}
	if same := rep.Cut(7); same.Truncated || same.Note != "" || len(same.Violations) != 7 {
		t.Errorf("cut at the total = %+v", same)
	}
}

func TestEmptySessionHasNoViolationAndNoNil(t *testing.T) {
	rep := newFixture().run()
	if rep.Total != 0 || rep.Violations == nil || rep.Counts.ByRule == nil {
		t.Errorf("report = %+v", rep)
	}
}

func TestRulesAreDeclaredOnce(t *testing.T) {
	seen := map[string]bool{}
	var enforced []string
	for _, r := range Rules {
		if seen[r.ID] {
			t.Errorf("rule %s declared twice", r.ID)
		}
		seen[r.ID] = true
		if r.Name == "" || r.Summary == "" || r.eval == nil {
			t.Errorf("rule %s is incomplete", r.ID)
		}
		// The viewer's legend repeats each summary as text.
		if strings.ContainsAny(r.Summary, "\n<>&") {
			t.Errorf("rule %s: summary %q is not one plain line", r.ID, r.Summary)
		}
		if r.Severity != Error && r.Severity != Warning {
			t.Errorf("rule %s: severity %q", r.ID, r.Severity)
		}
		if r.Enforced {
			enforced = append(enforced, r.ID)
		}
	}
	if !slices.Equal(enforced, ids("R1", "R3", "R5")) {
		t.Errorf("enforced rules = %v, want R1, R3, R5", enforced)
	}
}
