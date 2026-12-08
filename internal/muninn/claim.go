package muninn

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var (
	sha256Re  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hexAddrRe = regexp.MustCompile(`^0x[0-9a-fA-F]{1,16}$`)
	classRe   = regexp.MustCompile(`^L[^;\s()\[]+;$`)
	methodRe  = regexp.MustCompile(`^[^\s()]+\((\[*([ZBSCIJFD]|L[^;\s()]+;))*\)(V|\[*([ZBSCIJFD]|L[^;\s()]+;))$`)
)

// ValidationError lists every rule a refused claim broke.
type ValidationError struct {
	Violations []string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("claim refused, %d violation(s):\n- %s", len(e.Violations), strings.Join(e.Violations, "\n- "))
}

// AddClaim validates and stores a claim in sessionID, which must be open and
// belong to owner. A claim is never updated or deleted afterwards.
func (s *Store) AddClaim(ctx context.Context, owner, sessionID string, in ClaimInput) (*Claim, error) {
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
	id, createdAt := newID(), s.stamp()
	violations, err := validateClaim(ctx, tx, sess.ID, id, createdAt, in)
	if err != nil {
		return nil, err
	}
	if len(violations) > 0 {
		return nil, &ValidationError{Violations: violations}
	}

	c := &Claim{
		ID:          id,
		SessionID:   sess.ID,
		CreatedAt:   createdAt,
		Text:        in.Text,
		Kind:        in.Kind,
		Confidence:  in.Confidence,
		Supports:    append([]string{}, in.Supports...),
		DerivesFrom: append([]string{}, in.DerivesFrom...),
		Status:      StatusActive,
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO claims (id, session_id, created_at, text, kind, confidence) VALUES (?, ?, ?, ?, ?, ?)`,
		c.ID, c.SessionID, c.CreatedAt, c.Text, c.Kind, c.Confidence); err != nil {
		return nil, err
	}
	for i, id := range c.Supports {
		if _, err := tx.ExecContext(ctx, `INSERT INTO claim_supports (claim_id, position, observation_id) VALUES (?, ?, ?)`, c.ID, i, id); err != nil {
			return nil, err
		}
	}
	for i, id := range c.DerivesFrom {
		if _, err := tx.ExecContext(ctx, `INSERT INTO claim_derivations (claim_id, position, derives_from) VALUES (?, ?, ?)`, c.ID, i, id); err != nil {
			return nil, err
		}
	}
	for _, a := range in.Anchors {
		var offset any
		if a.Offset != nil {
			offset = *a.Offset
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO anchors (id, claim_id, created_at, observation_id, kind, origin,
				apk_sha256, dex, dex_sha256, class_desc, method_sig, bytecode_offset,
				elf, elf_sha256, arch, address, function_addr, entry)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			newID(), c.ID, c.CreatedAt, a.ObservationID, a.Kind, a.Origin,
			a.APKSHA256, a.DEX, a.DEXSHA256, a.Class, a.Method, offset,
			a.ELF, a.ELFSHA256, a.Arch, a.Address, a.Function, a.Entry); err != nil {
			return nil, err
		}
	}
	for _, t := range in.Triples {
		if _, err := tx.ExecContext(ctx, `INSERT INTO triples (id, claim_id, created_at, subject, predicate, object) VALUES (?, ?, ?, ?, ?, ?)`,
			newID(), c.ID, c.CreatedAt, t.Subject, t.Predicate, t.Object); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return c, nil
}

// Retract records, in sessionID, a retraction of claimID whose text is the reason.
func (s *Store) Retract(ctx context.Context, owner, sessionID, claimID, reason string) (*Claim, error) {
	return s.AddClaim(ctx, owner, sessionID, ClaimInput{Text: reason, Kind: KindRetraction, DerivesFrom: []string{claimID}})
}

// validateClaim checks in, to be stored as claim id at createdAt. Besides the
// per-claim rules it enforces R1, R3 and R5 of the graph checker
// (internal/muninn/check), which also reports claims stored before them.
func validateClaim(ctx context.Context, q querier, sessionID, id, createdAt string, in ClaimInput) ([]string, error) {
	var v []string
	add := func(format string, a ...any) { v = append(v, fmt.Sprintf(format, a...)) }

	if strings.TrimSpace(in.Text) == "" {
		add("text is empty")
	}
	switch in.Kind {
	case KindFact, KindInference, KindHypothesis, KindConclusion, KindRetraction:
	default:
		add("kind %q is not one of fact, inference, hypothesis, conclusion, retraction", in.Kind)
	}
	switch in.Confidence {
	case "", "low", "medium", "high":
	default:
		add("confidence %q is not one of low, medium, high", in.Confidence)
	}

	if err := checkRefs(ctx, q, "observations", "observation", "supports", sessionID, in.Supports, add); err != nil {
		return nil, err
	}
	if err := checkRefs(ctx, q, "claims", "claim", "derives_from", sessionID, in.DerivesFrom, add); err != nil {
		return nil, err
	}
	if err := checkGraphRules(ctx, q, sessionID, id, createdAt, in, add); err != nil {
		return nil, err
	}

	switch in.Kind {
	case KindFact:
		if len(in.Supports) == 0 {
			add("kind=fact must cite at least one observation in supports: a fact is something an observation shows")
		}
	case KindInference, KindConclusion:
		if len(in.Supports)+len(in.DerivesFrom) == 0 {
			add("kind=%s must cite at least one observation in supports or one claim in derives_from", in.Kind)
		}
	case KindRetraction:
		if len(in.DerivesFrom) != 1 {
			add("kind=retraction must name exactly the one claim it retracts in derives_from, got %d", len(in.DerivesFrom))
		} else if err := checkRetractable(ctx, q, sessionID, in.DerivesFrom[0], add); err != nil {
			return nil, err
		}
		if len(in.Anchors) > 0 {
			add("kind=retraction carries no anchor: it locates nothing, it withdraws a claim")
		}
	}

	for i, a := range in.Anchors {
		if err := checkAnchor(ctx, q, sessionID, fmt.Sprintf("anchors[%d]", i), a, add); err != nil {
			return nil, err
		}
	}
	for i, t := range in.Triples {
		if strings.TrimSpace(t.Subject) == "" || strings.TrimSpace(t.Predicate) == "" || strings.TrimSpace(t.Object) == "" {
			add("triples[%d]: subject, predicate and object are all required", i)
		}
	}
	return v, nil
}

// owner returns the session of a row of table, or ok=false if there is none.
func owner(ctx context.Context, q querier, table, id string) (session string, ok bool, err error) {
	err = q.QueryRowContext(ctx, `SELECT session_id FROM `+table+` WHERE id = ?`, id).Scan(&session)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return session, true, nil
}

func checkRefs(ctx context.Context, q querier, table, noun, field, sessionID string, ids []string, add func(string, ...any)) error {
	seen := map[string]bool{}
	for i, id := range ids {
		if seen[id] {
			add("%s[%d]: %s %s is cited twice", field, i, noun, id)
			continue
		}
		seen[id] = true
		sess, ok, err := owner(ctx, q, table, id)
		switch {
		case err != nil:
			return err
		case !ok:
			add("%s[%d]: no %s %q exists", field, i, noun, id)
		case sess != sessionID:
			add("%s[%d]: %s %s belongs to session %s, not to this session %s", field, i, noun, id, sess, sessionID)
		}
	}
	return nil
}

// checkGraphRules enforces the rules of the graph checker that one insertion
// can break: R3, a fact derives from no hypothesis; R5, nothing cited was
// created after the claim, which only clock skew or imported data can break;
// R1, derives_from closes no cycle, which a fresh id cannot do, asserted all
// the same. An id that is not in this session is left to checkRefs.
func checkGraphRules(ctx context.Context, q querier, sessionID, id, createdAt string, in ClaimInput, add func(string, ...any)) error {
	for i, o := range in.Supports {
		var at string
		err := q.QueryRowContext(ctx, `SELECT created_at FROM observations WHERE id = ? AND session_id = ?`, o, sessionID).Scan(&at)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if at > createdAt {
			add("supports[%d]: observation %s was created at %s, after this claim at %s (R5)", i, o, at, createdAt)
		}
	}
	for i, d := range in.DerivesFrom {
		var at, kind string
		err := q.QueryRowContext(ctx, `SELECT created_at, kind FROM claims WHERE id = ? AND session_id = ?`, d, sessionID).Scan(&at, &kind)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if in.Kind == KindFact && kind == KindHypothesis {
			add("derives_from[%d]: claim %s is a hypothesis, and a fact cannot derive from a hypothesis (R3): record an inference, or a fact that cites only observations and facts", i, d)
		}
		if at > createdAt {
			add("derives_from[%d]: claim %s was created at %s, after this claim at %s (R5)", i, d, at, createdAt)
		}
		var cycle int
		err = q.QueryRowContext(ctx, `WITH RECURSIVE up(id) AS (
				SELECT ?
				UNION SELECT l.derives_from FROM claim_derivations l JOIN up ON l.claim_id = up.id)
			SELECT count(*) FROM up WHERE id = ?`, d, id).Scan(&cycle)
		if err != nil {
			return err
		}
		if cycle > 0 {
			add("derives_from[%d]: claim %s derives from this claim %s, and citing it would close a cycle (R1)", i, d, id)
		}
	}
	return nil
}

func checkRetractable(ctx context.Context, q querier, sessionID, target string, add func(string, ...any)) error {
	var kind string
	err := q.QueryRowContext(ctx, `SELECT kind FROM claims WHERE id = ? AND session_id = ?`, target, sessionID).Scan(&kind)
	if errors.Is(err, sql.ErrNoRows) {
		// Already reported by checkRefs.
		return nil
	}
	if err != nil {
		return err
	}
	if kind == KindRetraction {
		add("derives_from[0]: claim %s is itself a retraction, and a retraction cannot be retracted", target)
	}
	var by string
	err = q.QueryRowContext(ctx, `SELECT c.id FROM claims c JOIN claim_derivations d ON d.claim_id = c.id
		WHERE c.kind = 'retraction' AND d.derives_from = ? ORDER BY c.created_at, c.id LIMIT 1`, target).Scan(&by)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return err
	default:
		add("derives_from[0]: claim %s is already retracted by %s", target, by)
	}
	return nil
}

func checkAnchor(ctx context.Context, q querier, sessionID, p string, a AnchorInput, add func(string, ...any)) error {
	// inputs is nil unless the observation exists in this session.
	var inputs []string
	if a.ObservationID == "" {
		add("%s: observation_id is required: the observation this location was read from", p)
	} else {
		sess, ok, err := owner(ctx, q, "observations", a.ObservationID)
		switch {
		case err != nil:
			return err
		case !ok:
			add("%s: no observation %q exists", p, a.ObservationID)
		case sess != sessionID:
			add("%s: observation %s belongs to session %s, not to this session %s", p, a.ObservationID, sess, sessionID)
		default:
			if inputs, err = inputHashes(ctx, q, a.ObservationID); err != nil {
				return err
			}
		}
	}
	switch a.Origin {
	case OriginApp, OriginThirdParty, OriginUnknown:
	default:
		add("%s: origin %q is not one of app, third_party, unknown", p, a.Origin)
	}

	required := func(field, val string) bool {
		if strings.TrimSpace(val) == "" {
			add("%s: %s is required for a %s anchor", p, field, a.Kind)
			return false
		}
		return true
	}
	sha := func(field, val string) {
		if !sha256Re.MatchString(val) {
			add("%s: %s must be a whole SHA-256, 64 lowercase hex characters, got %q", p, field, val)
		}
	}
	addr := func(field, val string) {
		if !hexAddrRe.MatchString(val) {
			add("%s: %s must be a hex virtual address such as 0x1a2b0, got %q", p, field, val)
		}
	}
	forbid := func(field string, set bool) {
		if set {
			add("%s: %s does not belong to a %s anchor", p, field, a.Kind)
		}
	}

	switch a.Kind {
	case AnchorJava:
		if a.APKSHA256 != "" {
			sha("apk_sha256", a.APKSHA256)
		}
		required("dex", a.DEX)
		if required("dex_sha256", a.DEXSHA256) {
			sha("dex_sha256", a.DEXSHA256)
		}
		if required("class", a.Class) && !classRe.MatchString(a.Class) {
			add("%s: class %q is not a DEX class descriptor such as Lcom/x/Y; - anchors carry the name read from the DEX, never a deobfuscated or renamed one", p, a.Class)
		}
		if required("method", a.Method) && !methodRe.MatchString(a.Method) {
			add("%s: method %q is not a name followed by a DEX method descriptor such as a(Ljava/lang/String;)V", p, a.Method)
		}
		if a.Offset != nil && *a.Offset < 0 {
			add("%s: offset %d is negative", p, *a.Offset)
		}
		forbid("elf", a.ELF != "")
		forbid("elf_sha256", a.ELFSHA256 != "")
		forbid("arch", a.Arch != "")
		forbid("address", a.Address != "")
		forbid("function", a.Function != "")
		forbid("entry", a.Entry != "")
	case AnchorNative:
		if a.APKSHA256 != "" {
			sha("apk_sha256", a.APKSHA256)
		}
		required("elf", a.ELF)
		if required("elf_sha256", a.ELFSHA256) {
			sha("elf_sha256", a.ELFSHA256)
		}
		required("arch", a.Arch)
		if required("address", a.Address) {
			addr("address", a.Address)
		}
		if a.Function != "" {
			addr("function", a.Function)
		}
		forbid("dex", a.DEX != "")
		forbid("dex_sha256", a.DEXSHA256 != "")
		forbid("class", a.Class != "")
		forbid("method", a.Method != "")
		forbid("offset", a.Offset != nil)
		forbid("entry", a.Entry != "")
	case AnchorResource:
		if required("apk_sha256", a.APKSHA256) {
			sha("apk_sha256", a.APKSHA256)
		}
		required("entry", a.Entry)
		forbid("dex", a.DEX != "")
		forbid("dex_sha256", a.DEXSHA256 != "")
		forbid("class", a.Class != "")
		forbid("method", a.Method != "")
		forbid("offset", a.Offset != nil)
		forbid("elf", a.ELF != "")
		forbid("elf_sha256", a.ELFSHA256 != "")
		forbid("arch", a.Arch != "")
		forbid("address", a.Address != "")
		forbid("function", a.Function != "")
	default:
		add("%s: kind %q is not one of java, native, resource", p, a.Kind)
	}

	if inputs != nil {
		checkAnchorHash(p, a, inputs, add)
	}
	return nil
}

// checkAnchorHash ties an anchor to the file passed to drakkar: the APK when
// apk_sha256 is given, else the raw DEX or ELF. A DEX or ELF inside an APK is
// not among the inputs, so its hash cannot be checked here.
func checkAnchorHash(p string, a AnchorInput, inputs []string, add func(string, ...any)) {
	field, value := "apk_sha256", a.APKSHA256
	if value == "" {
		switch a.Kind {
		case AnchorJava:
			field, value = "dex_sha256", a.DEXSHA256
		case AnchorNative:
			field, value = "elf_sha256", a.ELFSHA256
		}
	}
	// A missing or malformed value is already reported.
	if !sha256Re.MatchString(value) {
		return
	}
	if len(inputs) == 0 {
		add("%s: observation %s has no hashed file input (a directory or no file in its argv), so this anchor cannot be tied to a file: cite an observation of a single sample", p, a.ObservationID)
		return
	}
	for _, h := range inputs {
		if h == value {
			return
		}
	}
	add("%s: %s %s is not the SHA-256 of a file input of observation %s, whose inputs hash to [%s]", p, field, value, a.ObservationID, strings.Join(inputs, ", "))
	if a.Kind == AnchorJava && field == "dex_sha256" {
		add("%s: apk_sha256 may be omitted only for a raw DEX passed to drakkar, and dex_sha256 %s is not an input of observation %s", p, value, a.ObservationID)
	}
}

// inputHashes returns the distinct SHA-256 of an observation's file inputs, in
// argv order, never nil.
func inputHashes(ctx context.Context, q querier, observationID string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT sha256 FROM observation_inputs WHERE observation_id = ? ORDER BY argv_index`, observationID)
	if err != nil {
		return nil, err
	}
	out := []string{}
	seen := map[string]bool{}
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out, closeRows(rows)
}
