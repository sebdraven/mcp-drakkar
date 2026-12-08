package check

import (
	"fmt"
	"strings"

	"github.com/sebdraven/mcp-drakkar/internal/muninn"
)

type Severity string

const (
	Error   Severity = "error"
	Warning Severity = "warning"
)

// How to read Violation.Witness.
const (
	WitnessPath    = "path"    // each id cites the next, through derives_from then supports
	WitnessCycle   = "cycle"   // a path whose last id is its first
	WitnessReached = "reached" // every claim reached through derives_from, none citing an observation
	WitnessBases   = "bases"   // the claim's direct bases, supports then derives_from
	WitnessClaims  = "claims"  // the claims in conflict
)

// FunctionalPredicates are the triple predicates whose object is unique for a
// given subject (R7).
var FunctionalPredicates = []string{"first_version_with", "last_version_with", "hosted_on", "signed_by"}

// Rule is one check over a session. An enforced rule is also refused by
// trace_claim when a claim is stored.
type Rule struct {
	ID       string
	Name     string
	Severity Severity
	Enforced bool
	Summary  string
	eval     func(d *db, report func(Violation))
}

// Rules, in the order they are reported within a severity.
var Rules = []Rule{
	{ID: "R1", Name: "acyclic", Severity: Error, Enforced: true, eval: acyclic,
		Summary: "no claim reaches itself through derives_from."},
	{ID: "R2", Name: "grounded", Severity: Warning, eval: grounded,
		Summary: "every active inference and conclusion reaches at least one observation through derives_from, then supports."},
	{ID: "R3", Name: "no fact from hypothesis", Severity: Error, Enforced: true, eval: factFromHypothesis,
		Summary: "a fact never cites a hypothesis in derives_from."},
	{ID: "R3b", Name: "no fact over a hypothesis", Severity: Warning, eval: factOverHypothesis,
		Summary: "a fact does not reach a hypothesis through a chain of derives_from."},
	{ID: "R3c", Name: "conclusion beyond hypotheses", Severity: Warning, eval: conclusionOnHypotheses,
		Summary: "an active conclusion that builds on a hypothesis also has a path to an observation that passes through no hypothesis."},
	{ID: "R4", Name: "retracted dependency", Severity: Warning, eval: retractedDependency,
		Summary: "no active claim derives, directly or through other claims, from a retracted claim."},
	{ID: "R5", Name: "time order", Severity: Error, Enforced: true, eval: timeOrder,
		Summary: "a claim cites in supports and derives_from only observations and claims created before it."},
	{ID: "R6", Name: "confidence", Severity: Warning, eval: confidence,
		Summary: "an active inference or conclusion of confidence high rests on an observation or on a claim of confidence medium or high, not only on claims of confidence low or not assessed."},
	{ID: "R7", Name: "functional triples", Severity: Warning, eval: functionalTriples,
		Summary: "two active claims never give different objects to one subject with a functional predicate: " + strings.Join(FunctionalPredicates, ", ") + "."},
	{ID: "R8", Name: "integrity", Severity: Warning, eval: taintedSupport,
		Summary: "no active claim cites in supports an observation whose envelope.json is missing or no longer matches its recorded SHA-256."},
}

// R1  cycle(x) :- reach(x, x).
func acyclic(d *db, report func(Violation)) {
	seen := map[string]bool{}
	for _, c := range d.claims {
		if seen[c.ID] || !d.reaches(c.ID, c.ID) {
			continue
		}
		cyc := d.path(c.ID, c.ID)
		members := cyc[:len(cyc)-1]
		for _, m := range members {
			seen[m] = true
		}
		report(Violation{
			Message:   fmt.Sprintf("claim %s derives from itself through a cycle of %d derives_from link(s)", c.ID, len(members)),
			Claims:    append([]string{}, members...),
			Witness:   cyc,
			WitnessIs: WitnessCycle,
		})
	}
}

// R2  ungrounded(c) :- claim(c, inference|conclusion, _, active, _), not grounded(c).
func grounded(d *db, report func(Violation)) {
	for _, c := range d.claims {
		if !c.active() || !c.is(muninn.KindInference, muninn.KindConclusion) {
			continue
		}
		if _, ok := d.grounded[c.ID]; ok {
			continue
		}
		reached := append([]string{}, d.reachOrder[c.ID]...)
		msg := fmt.Sprintf("active %s %s reaches no observation: it cites none in supports and derives from no claim", c.Kind, c.ID)
		if len(reached) > 0 {
			msg = fmt.Sprintf("active %s %s reaches no observation: none of the %d claim(s) it reaches through derives_from cites one in supports", c.Kind, c.ID, len(reached))
		}
		report(Violation{
			Message:   msg,
			Claims:    []string{c.ID},
			Witness:   reached,
			WitnessIs: WitnessReached,
		})
	}
}

// R3  factFromHypothesis(f, h) :- claim(f, fact, ...), derives(f, h), claim(h, hypothesis, ...).
func factFromHypothesis(d *db, report func(Violation)) {
	for _, e := range d.derives {
		if d.claim[e.From].Kind != muninn.KindFact || d.claim[e.To].Kind != muninn.KindHypothesis {
			continue
		}
		report(Violation{
			Message:   fmt.Sprintf("fact %s cites hypothesis %s in derives_from", e.From, e.To),
			Claims:    []string{e.From, e.To},
			Witness:   []string{e.From, e.To},
			WitnessIs: WitnessPath,
		})
	}
}

// R3b factOverHypothesis(f, h) :- claim(f, fact, ...), reach(f, h), claim(h, hypothesis, ...), not derives(f, h).
func factOverHypothesis(d *db, report func(Violation)) {
	for _, c := range d.claims {
		if c.Kind != muninn.KindFact {
			continue
		}
		for _, z := range d.reachOrder[c.ID] {
			if d.claim[z].Kind != muninn.KindHypothesis || d.reach[c.ID][z] == c.ID {
				continue
			}
			p := d.path(c.ID, z)
			report(Violation{
				Message:   fmt.Sprintf("fact %s reaches hypothesis %s through %d derives_from links", c.ID, z, len(p)-1),
				Claims:    []string{c.ID, z},
				Witness:   p,
				WitnessIs: WitnessPath,
			})
		}
	}
}

// R3c restsOnHypotheses(c) :- claim(c, conclusion, _, active, _), reach(c, h),
//
//	claim(h, hypothesis, ...), not groundedNoHyp(c).
func conclusionOnHypotheses(d *db, report func(Violation)) {
	for _, c := range d.claims {
		if !c.active() || c.Kind != muninn.KindConclusion {
			continue
		}
		if _, ok := d.groundedNoHyp[c.ID]; ok {
			continue
		}
		var hyps []string
		for _, z := range d.reachOrder[c.ID] {
			if d.claim[z].Kind == muninn.KindHypothesis {
				hyps = append(hyps, z)
			}
		}
		if len(hyps) == 0 {
			continue
		}
		v := Violation{Claims: append([]string{c.ID}, hyps...), WitnessIs: WitnessPath}
		if _, ok := d.grounded[c.ID]; ok {
			v.Witness = chain(d.grounded, c.ID)
			v.Observations = []string{v.Witness[len(v.Witness)-1]}
			v.Message = fmt.Sprintf("active conclusion %s reaches an observation only through a hypothesis", c.ID)
		} else {
			v.Witness = d.path(c.ID, hyps[0])
			v.Message = fmt.Sprintf("active conclusion %s reaches no observation and rests on %d hypothesis(es)", c.ID, len(hyps))
		}
		report(v)
	}
}

// R4  retractedDependency(c, r) :- claim(c, _, _, active, _), reach(c, r), claim(r, _, _, retracted, _).
func retractedDependency(d *db, report func(Violation)) {
	for _, c := range d.claims {
		if !c.active() {
			continue
		}
		for _, z := range d.reachOrder[c.ID] {
			if d.claim[z].Status != muninn.StatusRetracted {
				continue
			}
			p := d.path(c.ID, z)
			report(Violation{
				Message:   fmt.Sprintf("active claim %s derives from retracted claim %s through %d derives_from link(s)", c.ID, z, len(p)-1),
				Claims:    []string{c.ID, z},
				Witness:   p,
				WitnessIs: WitnessPath,
			})
		}
	}
}

// R5  citesLater(c, x) :- claim(c, ..., t), supports(c, x), obs(x, t2, _), t2 > t.
//
//	citesLater(c, x) :- claim(c, ..., t), derives(c, x) or retracts(c, x), claim(x, ..., t2), t2 > t.
func timeOrder(d *db, report func(Violation)) {
	for _, c := range d.claims {
		for _, o := range d.supportsOf[c.ID] {
			if x, ok := d.obs[o]; ok && x.CreatedAt > c.CreatedAt {
				report(Violation{
					Message:      fmt.Sprintf("claim %s, created at %s, cites in supports observation %s, created later at %s", c.ID, c.CreatedAt, o, x.CreatedAt),
					Claims:       []string{c.ID},
					Observations: []string{o},
					Witness:      []string{c.ID, o},
					WitnessIs:    WitnessPath,
				})
			}
		}
		for _, p := range append(append([]string{}, d.derivesOf[c.ID]...), d.retractsOf[c.ID]...) {
			if x, ok := d.claim[p]; ok && x.CreatedAt > c.CreatedAt {
				report(Violation{
					Message:   fmt.Sprintf("claim %s, created at %s, cites in derives_from claim %s, created later at %s", c.ID, c.CreatedAt, p, x.CreatedAt),
					Claims:    []string{c.ID, p},
					Witness:   []string{c.ID, p},
					WitnessIs: WitnessPath,
				})
			}
		}
	}
}

// R6  overconfident(c) :- claim(c, inference|conclusion, high, active, _),
//
//	not supports(c, _), not (derives(c, b), claim(b, _, medium|high, ...)).
func confidence(d *db, report func(Violation)) {
	for _, c := range d.claims {
		if !c.active() || c.Confidence != "high" || !c.is(muninn.KindInference, muninn.KindConclusion) {
			continue
		}
		if len(d.supportsOf[c.ID]) > 0 {
			continue
		}
		bases := d.derivesOf[c.ID]
		strong, allLow := false, len(bases) > 0
		for _, b := range bases {
			switch d.claim[b].Confidence {
			case "medium", "high":
				strong = true
			}
			if d.claim[b].Confidence != "low" {
				allLow = false
			}
		}
		if strong {
			continue
		}
		why := "no base is an observation or a claim of confidence medium or high"
		if allLow {
			why = "every base is a claim of confidence low"
		}
		report(Violation{
			Message:   fmt.Sprintf("active %s %s has confidence high, but %s", c.Kind, c.ID, why),
			Claims:    append([]string{c.ID}, bases...),
			Witness:   append([]string{}, bases...),
			WitnessIs: WitnessBases,
		})
	}
}

// R7  conflict(a, b) :- triple(a, s, p, o1), triple(b, s, p, o2), functional(p),
//
//	o1 != o2, a before b, claim(a, _, _, active, _), claim(b, _, _, active, _).
func functionalTriples(d *db, report func(Violation)) {
	functional := map[string]bool{}
	for _, p := range FunctionalPredicates {
		functional[p] = true
	}
	order := map[string]int{}
	for i, c := range d.claims {
		order[c.ID] = i
	}
	type key struct{ subject, predicate string }
	type use struct{ claim, object string }
	var keys []key
	uses := map[key][]use{}
	for _, t := range d.triples {
		p := strings.TrimSpace(t.Predicate)
		if !functional[p] || !d.claim[t.Claim].active() {
			continue
		}
		k := key{strings.TrimSpace(t.Subject), p}
		if _, ok := uses[k]; !ok {
			keys = append(keys, k)
		}
		uses[k] = append(uses[k], use{t.Claim, strings.TrimSpace(t.Object)})
	}
	for _, k := range keys {
		seen := map[[2]string]bool{}
		us := uses[k]
		for i := range us {
			for j := i + 1; j < len(us); j++ {
				a, b := us[i], us[j]
				if a.claim == b.claim || a.object == b.object {
					continue
				}
				if order[b.claim] < order[a.claim] {
					a, b = b, a
				}
				pair := [2]string{a.claim, b.claim}
				if seen[pair] {
					continue
				}
				seen[pair] = true
				report(Violation{
					Message:   fmt.Sprintf("active claims %s and %s give %q %s two objects, %q and %q, and %s is functional", a.claim, b.claim, k.subject, k.predicate, a.object, b.object, k.predicate),
					Claims:    []string{a.claim, b.claim},
					Witness:   []string{a.claim, b.claim},
					WitnessIs: WitnessClaims,
				})
			}
		}
	}
}

// R8  tainted(c, o) :- claim(c, _, _, active, _), supports(c, o), obs(o, _, missing|mismatch).
func taintedSupport(d *db, report func(Violation)) {
	for _, c := range d.claims {
		if !c.active() {
			continue
		}
		for _, o := range d.supportsOf[c.ID] {
			x, ok := d.obs[o]
			if !ok || (x.Integrity != muninn.IntegrityMissing && x.Integrity != muninn.IntegrityMismatch) {
				continue
			}
			report(Violation{
				Message:      fmt.Sprintf("active claim %s cites in supports observation %s, whose envelope.json is %s", c.ID, o, x.Integrity),
				Claims:       []string{c.ID},
				Observations: []string{o},
				Witness:      []string{c.ID, o},
				WitnessIs:    WitnessPath,
			})
		}
	}
}
