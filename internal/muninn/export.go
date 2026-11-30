package muninn

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/sebdraven/mcp-drakkar/internal/version"
)

const (
	ExportFormat      = "drakkar-muninn-export"
	AnnotationsFormat = "drakkar-muninn-annotations"
	FormatVersion     = 1
	ImageBaseAssumed  = "0x0"

	LabelMax = 80

	TargetAPK = "apk"
	TargetDEX = "dex"
	TargetELF = "elf"
)

// Exporter names the program that writes an export.
type Exporter string

const (
	ExporterServer Exporter = "mcp-drakkar"
	ExporterViewer Exporter = "drakkar-muninn"
)

type ExportedBy struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Generator says which releases recorded the session and which one wrote the
// document.
type Generator struct {
	ServerVersions  []string   `json:"server_versions"`
	DrakkarVersions []string   `json:"drakkar_versions"`
	ExportedBy      ExportedBy `json:"exported_by"`
}

func exportedBy(by Exporter) (ExportedBy, error) {
	switch by {
	case ExporterServer, ExporterViewer:
		return ExportedBy{Name: string(by), Version: version.Version}, nil
	}
	return ExportedBy{}, fmt.Errorf("exporter %q is not one of %s, %s", by, ExporterServer, ExporterViewer)
}

// Export is the whole session, for a verifying agent.
type Export struct {
	Format        string        `json:"format"`
	FormatVersion int           `json:"format_version"`
	Session       Session       `json:"session"`
	Generator     Generator     `json:"generator"`
	Observations  []Observation `json:"observations"`
	Claims        []Claim       `json:"claims"`
	Anchors       []Anchor      `json:"anchors"`
	Triples       []Triple      `json:"triples"`
}

func (e *Export) Counts() Counts {
	return Counts{Observations: len(e.Observations), Claims: len(e.Claims), Anchors: len(e.Anchors), Triples: len(e.Triples)}
}

// Export reads one session whole. Every list is ordered by created_at, then id.
// by is the program writing the export, for generator.exported_by.
func (s *Store) Export(ctx context.Context, sessionID string, by Exporter) (*Export, error) {
	eb, err := exportedBy(by)
	if err != nil {
		return nil, err
	}
	ex, err := s.read(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	ex.Generator.ExportedBy = eb
	return ex, nil
}

// read is Export without generator.exported_by.
func (s *Store) read(ctx context.Context, sessionID string) (*Export, error) {
	sess, err := s.Session(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	obs, err := s.sessionObservations(ctx, sess.ID)
	if err != nil {
		return nil, err
	}
	claims, err := s.claims(ctx, sess.ID)
	if err != nil {
		return nil, err
	}
	anchors, err := s.anchors(ctx, sess.ID)
	if err != nil {
		return nil, err
	}
	verifyHashes(anchors, obs)
	triples, err := s.triples(ctx, sess.ID)
	if err != nil {
		return nil, err
	}
	return &Export{
		Format:        ExportFormat,
		FormatVersion: FormatVersion,
		Session:       *sess,
		Generator:     generator(obs),
		Observations:  obs,
		Claims:        claims,
		Anchors:       anchors,
		Triples:       triples,
	}, nil
}

// generator leaves exported_by to Export.
func generator(obs []Observation) Generator {
	return Generator{
		ServerVersions:  distinct(obs, func(o Observation) string { return o.ServerVersion }),
		DrakkarVersions: distinct(obs, func(o Observation) string { return o.DrakkarVersion }),
	}
}

func distinct(obs []Observation, field func(Observation) string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, o := range obs {
		if v := field(o); v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

// verifyHashes fills hashes_verified: the anchor's SHA-256 fields whose value
// is the hash of a file input of the observation the anchor cites.
func verifyHashes(anchors []Anchor, obs []Observation) {
	inputs := make(map[string]map[string]bool, len(obs))
	for _, o := range obs {
		set := make(map[string]bool, len(o.Inputs))
		for _, in := range o.Inputs {
			set[in.SHA256] = true
		}
		inputs[o.ID] = set
	}
	for i := range anchors {
		a := &anchors[i]
		a.HashesVerified = []string{}
		set := inputs[a.ObservationID]
		for _, f := range []struct{ name, value string }{
			{"apk_sha256", a.APKSHA256},
			{"dex_sha256", a.DEXSHA256},
			{"elf_sha256", a.ELFSHA256},
		} {
			if f.value != "" && set[f.value] {
				a.HashesVerified = append(a.HashesVerified, f.name)
			}
		}
	}
}

type AnnotationSession struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	CreatedAt string `json:"created_at"`
}

type Target struct {
	Kind      string `json:"kind"`
	SHA256    string `json:"sha256"`
	PathInAPK string `json:"path_in_apk,omitempty"`
	Arch      string `json:"arch,omitempty"`
}

type Annotation struct {
	Anchor      Anchor   `json:"anchor"`
	ClaimID     string   `json:"claim_id"`
	ClaimKind   string   `json:"claim_kind"`
	Text        string   `json:"text"`
	Confidence  string   `json:"confidence,omitempty"`
	Status      string   `json:"status"`
	Supports    []string `json:"supports"`
	DerivesFrom []string `json:"derives_from"`
	Label       string   `json:"label"`
}

// Annotations is one annotation per (claim, anchor), for third-party tools.
type Annotations struct {
	Format           string            `json:"format"`
	FormatVersion    int               `json:"format_version"`
	Session          AnnotationSession `json:"session"`
	Generator        Generator         `json:"generator"`
	ImageBaseAssumed string            `json:"image_base_assumed"`
	Targets          []Target          `json:"targets"`
	Annotations      []Annotation      `json:"annotations"`
}

// Annotations reads one session as annotations; by is the program writing them.
func (s *Store) Annotations(ctx context.Context, sessionID string, by Exporter) (*Annotations, error) {
	ex, err := s.read(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	return BuildAnnotations(ex, by)
}

// BuildAnnotations leaves out retractions and claims without anchors; both stay
// in the full export. generator.exported_by is set from by, whatever ex carries.
func BuildAnnotations(ex *Export, by Exporter) (*Annotations, error) {
	eb, err := exportedBy(by)
	if err != nil {
		return nil, err
	}
	gen := ex.Generator
	gen.ExportedBy = eb
	out := &Annotations{
		Format:           AnnotationsFormat,
		FormatVersion:    FormatVersion,
		Session:          AnnotationSession{ID: ex.Session.ID, Title: ex.Session.Title, CreatedAt: ex.Session.CreatedAt},
		Generator:        gen,
		ImageBaseAssumed: ImageBaseAssumed,
		Targets:          []Target{},
		Annotations:      []Annotation{},
	}
	claims := make(map[string]Claim, len(ex.Claims))
	for _, c := range ex.Claims {
		claims[c.ID] = c
	}
	targets := map[Target]bool{}
	for _, a := range ex.Anchors {
		c, ok := claims[a.ClaimID]
		if !ok || c.Kind == KindRetraction {
			continue
		}
		for _, t := range anchorTargets(a) {
			targets[t] = true
		}
		out.Annotations = append(out.Annotations, Annotation{
			Anchor:      a,
			ClaimID:     c.ID,
			ClaimKind:   c.Kind,
			Text:        c.Text,
			Confidence:  c.Confidence,
			Status:      c.Status,
			Supports:    c.Supports,
			DerivesFrom: c.DerivesFrom,
			Label:       Label(c.Text),
		})
	}
	for t := range targets {
		out.Targets = append(out.Targets, t)
	}
	sort.Slice(out.Targets, func(i, j int) bool {
		x, y := out.Targets[i], out.Targets[j]
		if x.SHA256 != y.SHA256 {
			return x.SHA256 < y.SHA256
		}
		if x.Kind != y.Kind {
			return x.Kind < y.Kind
		}
		if x.PathInAPK != y.PathInAPK {
			return x.PathInAPK < y.PathInAPK
		}
		return x.Arch < y.Arch
	})
	sort.SliceStable(out.Annotations, func(i, j int) bool {
		return annotationLess(out.Annotations[i].Anchor, out.Annotations[j].Anchor)
	})
	return out, nil
}

func anchorTargets(a Anchor) []Target {
	var ts []Target
	if a.APKSHA256 != "" {
		ts = append(ts, Target{Kind: TargetAPK, SHA256: a.APKSHA256})
	}
	switch a.Kind {
	case AnchorJava:
		ts = append(ts, Target{Kind: TargetDEX, SHA256: a.DEXSHA256, PathInAPK: a.DEX})
	case AnchorNative:
		t := Target{Kind: TargetELF, SHA256: a.ELFSHA256, Arch: a.Arch}
		if a.APKSHA256 != "" {
			t.PathInAPK = a.ELF
		}
		ts = append(ts, t)
	}
	return ts
}

// targetSHA256 is the file an anchor's location is read in.
func targetSHA256(a Anchor) string {
	switch a.Kind {
	case AnchorJava:
		return a.DEXSHA256
	case AnchorNative:
		return a.ELFSHA256
	default:
		return a.APKSHA256
	}
}

func annotationLess(x, y Anchor) bool {
	if a, b := targetSHA256(x), targetSHA256(y); a != b {
		return a < b
	}
	if x.Kind != y.Kind {
		return x.Kind < y.Kind
	}
	switch x.Kind {
	case AnchorNative:
		if a, b := hexValue(x.Address), hexValue(y.Address); a != b {
			return a < b
		}
	case AnchorJava:
		if x.Class != y.Class {
			return x.Class < y.Class
		}
		if x.Method != y.Method {
			return x.Method < y.Method
		}
		if a, b := offsetValue(x.Offset), offsetValue(y.Offset); a != b {
			return a < b
		}
	case AnchorResource:
		if x.Entry != y.Entry {
			return x.Entry < y.Entry
		}
	}
	if x.CreatedAt != y.CreatedAt {
		return x.CreatedAt < y.CreatedAt
	}
	if x.ClaimID != y.ClaimID {
		return x.ClaimID < y.ClaimID
	}
	return x.ID < y.ID
}

func hexValue(s string) uint64 {
	v, _ := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(s), "0x"), 16, 64)
	return v
}

// offsetValue puts an anchor without offset before every offset.
func offsetValue(p *int64) int64 {
	if p == nil {
		return -1
	}
	return *p
}

// Label is text on one line, at most LabelMax characters, cut on a word
// boundary and ended with an ellipsis when cut.
func Label(text string) string {
	t := strings.Join(strings.Fields(text), " ")
	if utf8.RuneCountInString(t) <= LabelMax {
		return t
	}
	r := []rune(t)
	k := LabelMax - 1
	if r[k] != ' ' {
		for i := k - 1; i > 0; i-- {
			if r[i] == ' ' {
				k = i
				break
			}
		}
	}
	return strings.TrimRight(string(r[:k]), " ") + "…"
}

// ExportPath and AnnotationsPath are where trace_export and
// trace_export_annotations write, next to the Muninn database.
func ExportPath(dbPath, sessionID string) string {
	return filepath.Join(filepath.Dir(dbPath), "export-"+sessionID+".json")
}

func AnnotationsPath(dbPath, sessionID string) string {
	return filepath.Join(filepath.Dir(dbPath), "annotations-"+sessionID+".json")
}

// WriteJSON replaces path with one rename.
func WriteJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding %s: %w", path, err)
	}
	b = append(b, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Chmod(0o644)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return nil
}
