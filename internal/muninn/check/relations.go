// Package check evaluates rules over a whole Muninn session. The session is
// loaded into relations, the recursive ones are closed by a semi-naive
// fixpoint, and each rule reports its violations with the ids involved and
// the chain that shows it.
package check

import "github.com/sebdraven/mcp-drakkar/internal/muninn"

// Base relations, loaded from one session:
//
//	obs(id, created_at, integrity)
//	claim(id, kind, confidence, status, created_at)
//	supports(claim, obs)
//	derives(claim, claim)         derives_from of every claim but a retraction
//	retracts(retraction, claim)   derives_from of a retraction
//	triple(claim, subject, predicate, object)
//
// Derived relations, closed by semi-naive fixpoint:
//
//	reach(x, z)        :- derives(x, z).
//	reach(x, z)        :- reach(x, y), derives(y, z).
//	grounded(c)        :- supports(c, _).
//	grounded(c)        :- derives(c, d), grounded(d).
//	groundedNoHyp(c)   :- supports(c, _), claim(c, k, ...), k != hypothesis.
//	groundedNoHyp(c)   :- derives(c, d), groundedNoHyp(d), claim(c, k, ...), k != hypothesis.

type obsRow struct{ ID, CreatedAt, Integrity string }

type claimRow struct{ ID, Kind, Confidence, Status, CreatedAt string }

func (c claimRow) active() bool { return c.Status == muninn.StatusActive }

func (c claimRow) is(kinds ...string) bool {
	for _, k := range kinds {
		if c.Kind == k {
			return true
		}
	}
	return false
}

type edge struct{ From, To string }

type tripleRow struct{ Claim, Subject, Predicate, Object string }

// hop is the next step from a grounded claim towards an observation: a claim,
// or the observation itself when obs is set.
type hop struct {
	to  string
	obs bool
}

type db struct {
	obs     map[string]obsRow
	claims  []claimRow
	claim   map[string]claimRow
	triples []tripleRow

	supports, derives []edge

	// Indexes: supportsOf[c], derivesOf[c] and retractsOf[c] by the citing
	// claim, derivedBy[d] by the claim derived from.
	supportsOf, derivesOf, retractsOf, derivedBy map[string][]string

	// reach[x][z] is the claim before z on the first path found from x, x
	// itself for a direct edge; reachOrder[x] lists each z in the order found.
	// Every round extends paths by one edge, so the first path is a shortest.
	reach      map[string]map[string]string
	reachOrder map[string][]string

	grounded, groundedNoHyp map[string]hop
}

// load reads g into relations; an observation missing from integrity is ok.
func load(g *muninn.Graph, integrity map[string]string) *db {
	d := &db{
		obs:        map[string]obsRow{},
		claim:      map[string]claimRow{},
		supportsOf: map[string][]string{},
		derivesOf:  map[string][]string{},
		retractsOf: map[string][]string{},
		derivedBy:  map[string][]string{},
	}
	for _, o := range g.Observations {
		in := integrity[o.ID]
		if in == "" {
			in = muninn.IntegrityOK
		}
		d.obs[o.ID] = obsRow{ID: o.ID, CreatedAt: o.CreatedAt, Integrity: in}
	}
	for _, c := range g.Claims {
		r := claimRow{ID: c.ID, Kind: c.Kind, Confidence: c.Confidence, Status: c.Status, CreatedAt: c.CreatedAt}
		d.claims = append(d.claims, r)
		d.claim[c.ID] = r
		for _, o := range c.Supports {
			d.supports = append(d.supports, edge{c.ID, o})
			d.supportsOf[c.ID] = append(d.supportsOf[c.ID], o)
		}
		for _, p := range c.DerivesFrom {
			if c.Kind == muninn.KindRetraction {
				d.retractsOf[c.ID] = append(d.retractsOf[c.ID], p)
				continue
			}
			d.derives = append(d.derives, edge{c.ID, p})
			d.derivesOf[c.ID] = append(d.derivesOf[c.ID], p)
			d.derivedBy[p] = append(d.derivedBy[p], c.ID)
		}
	}
	for _, t := range g.Triples {
		d.triples = append(d.triples, tripleRow{Claim: t.ClaimID, Subject: t.Subject, Predicate: t.Predicate, Object: t.Object})
	}
	d.closeReach()
	d.grounded = d.ground(func(string) bool { return true })
	d.groundedNoHyp = d.ground(func(c string) bool { return d.claim[c].Kind != muninn.KindHypothesis })
	return d
}

func (d *db) closeReach() {
	d.reach = map[string]map[string]string{}
	d.reachOrder = map[string][]string{}
	add := func(x, z, via string) bool {
		if d.reach[x] == nil {
			d.reach[x] = map[string]string{}
		}
		if _, ok := d.reach[x][z]; ok {
			return false
		}
		d.reach[x][z] = via
		d.reachOrder[x] = append(d.reachOrder[x], z)
		return true
	}
	var delta []edge
	for _, e := range d.derives {
		if add(e.From, e.To, e.From) {
			delta = append(delta, e)
		}
	}
	for len(delta) > 0 {
		var next []edge
		for _, xy := range delta {
			for _, z := range d.derivesOf[xy.To] {
				if add(xy.From, z, xy.To) {
					next = append(next, edge{xy.From, z})
				}
			}
		}
		delta = next
	}
}

// ground closes grounded over the claims admit lets through.
func (d *db) ground(admit func(string) bool) map[string]hop {
	g := map[string]hop{}
	var delta []string
	for _, s := range d.supports {
		if _, ok := g[s.From]; ok || !admit(s.From) {
			continue
		}
		g[s.From] = hop{to: s.To, obs: true}
		delta = append(delta, s.From)
	}
	for len(delta) > 0 {
		var next []string
		for _, y := range delta {
			for _, c := range d.derivedBy[y] {
				if _, ok := g[c]; ok || !admit(c) {
					continue
				}
				g[c] = hop{to: y}
				next = append(next, c)
			}
		}
		delta = next
	}
	return g
}

func (d *db) reaches(x, z string) bool {
	_, ok := d.reach[x][z]
	return ok
}

// path is the first path found from x to z through derives: x, ..., z. For
// x == z it is the cycle, x at both ends.
func (d *db) path(x, z string) []string {
	rev := []string{z}
	for cur := z; ; {
		p := d.reach[x][cur]
		if p == x {
			break
		}
		rev = append(rev, p)
		cur = p
	}
	rev = append(rev, x)
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev
}

// chain follows h from c down to an observation: c, ..., observation.
func chain(h map[string]hop, c string) []string {
	out := []string{c}
	for cur := c; ; {
		s := h[cur]
		out = append(out, s.to)
		if s.obs {
			return out
		}
		cur = s.to
	}
}
