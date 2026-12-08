package check

import (
	"context"
	"fmt"

	"github.com/sebdraven/mcp-drakkar/internal/muninn"
)

// Violation is one breach of a rule. Every id is whole.
type Violation struct {
	Rule         string   `json:"rule"`
	Severity     Severity `json:"severity"`
	Message      string   `json:"message"`
	Claims       []string `json:"claims"`
	Observations []string `json:"observations"`
	Witness      []string `json:"witness"`
	WitnessIs    string   `json:"witness_is"`
}

type RuleCount struct {
	Rule     string   `json:"rule"`
	Name     string   `json:"name"`
	Severity Severity `json:"severity"`
	Enforced bool     `json:"enforced"`
	Count    int      `json:"count"`
}

// Counts are exact, whatever was cut from Violations.
type Counts struct {
	Errors   int         `json:"errors"`
	Warnings int         `json:"warnings"`
	ByRule   []RuleCount `json:"by_rule"`
}

// Report lists violations errors first, then in the order of Rules.
type Report struct {
	SessionID  string      `json:"session_id"`
	Counts     Counts      `json:"counts"`
	Total      int         `json:"total"`
	Returned   int         `json:"returned"`
	Truncated  bool        `json:"truncated"`
	Violations []Violation `json:"violations"`
	Note       string      `json:"note,omitempty"`
}

// Session reads sessionID from store, hashes the envelope of each of its
// observations, and evaluates every rule. It never writes.
func Session(ctx context.Context, store *muninn.Store, sessionID string) (*Report, error) {
	g, err := store.Graph(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	integrity := make(map[string]string, len(g.Observations))
	for _, o := range g.Observations {
		in, _, err := muninn.EnvelopeIntegrity(o)
		if err != nil {
			return nil, fmt.Errorf("observation %s: %w", o.ID, err)
		}
		integrity[o.ID] = in
	}
	return Evaluate(sessionID, g, integrity), nil
}

// Evaluate runs every rule over g. integrity gives the envelope integrity of
// each observation; one that is absent is taken as ok.
func Evaluate(sessionID string, g *muninn.Graph, integrity map[string]string) *Report {
	d := load(g, integrity)
	rep := &Report{SessionID: sessionID, Counts: Counts{ByRule: []RuleCount{}}, Violations: []Violation{}}
	found := make([][]Violation, len(Rules))
	for i, r := range Rules {
		r.eval(d, func(v Violation) {
			v.Rule, v.Severity = r.ID, r.Severity
			v.Claims, v.Observations, v.Witness = orEmpty(v.Claims), orEmpty(v.Observations), orEmpty(v.Witness)
			found[i] = append(found[i], v)
		})
		rep.Counts.ByRule = append(rep.Counts.ByRule, RuleCount{Rule: r.ID, Name: r.Name, Severity: r.Severity, Enforced: r.Enforced, Count: len(found[i])})
		if r.Severity == Error {
			rep.Counts.Errors += len(found[i])
		} else {
			rep.Counts.Warnings += len(found[i])
		}
	}
	for _, sev := range []Severity{Error, Warning} {
		for i, r := range Rules {
			if r.Severity == sev {
				rep.Violations = append(rep.Violations, found[i]...)
			}
		}
	}
	rep.Total = len(rep.Violations)
	rep.Returned = rep.Total
	return rep
}

// Cut returns a copy of r with at most maxRows violations, the note giving
// the exact totals when some are left out.
func (r *Report) Cut(maxRows int) *Report {
	out := *r
	if maxRows < 0 || len(r.Violations) <= maxRows {
		return &out
	}
	out.Violations = r.Violations[:maxRows]
	out.Returned = maxRows
	out.Truncated = true
	out.Note = fmt.Sprintf("%d of %d violations returned, errors first: %d error(s) and %d warning(s) in all, and counts.by_rule gives the exact total of each rule; raise max_rows, or read GET /api/sessions/%s/check of drakkar-muninn, for the rest",
		maxRows, r.Total, r.Counts.Errors, r.Counts.Warnings, r.SessionID)
	return &out
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
