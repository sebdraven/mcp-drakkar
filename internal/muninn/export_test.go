package muninn

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/sebdraven/mcp-drakkar/internal/version"
)

func TestExportOrderIsCreatedAtThenID(t *testing.T) {
	s := openTest(t)
	// One instant for every row, so that only the id can order them.
	frozen := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return frozen }
	sess := start(t, s, "a")
	obs := observe(t, s)
	for i := 0; i < 8; i++ {
		claim(t, s, ClaimInput{Text: "x", Kind: KindFact, Supports: []string{obs}, Anchors: []AnchorInput{resourceAnchor(obs), javaAnchor(obs)},
			Triples: []TripleInput{{Subject: "s", Predicate: "p", Object: "o"}}})
	}
	s.now = func() time.Time { return frozen.Add(time.Second) }
	claim(t, s, ClaimInput{Text: "later", Kind: KindHypothesis})

	ex, err := s.Export(context.Background(), sess.ID, ExporterServer)
	if err != nil {
		t.Fatal(err)
	}
	if ex.Format != ExportFormat || ex.FormatVersion != FormatVersion || ex.Session.ID != sess.ID {
		t.Errorf("header = %s %d %+v", ex.Format, ex.FormatVersion, ex.Session)
	}
	for i := 1; i < len(ex.Claims); i++ {
		a, b := ex.Claims[i-1], ex.Claims[i]
		if a.CreatedAt > b.CreatedAt || a.CreatedAt == b.CreatedAt && a.ID >= b.ID {
			t.Errorf("claims out of order at %d: %s/%s then %s/%s", i, a.CreatedAt, a.ID, b.CreatedAt, b.ID)
		}
	}
	if last := ex.Claims[len(ex.Claims)-1]; last.Text != "later" {
		t.Errorf("the last claim is %q", last.Text)
	}
	for i := 1; i < len(ex.Anchors); i++ {
		a, b := ex.Anchors[i-1], ex.Anchors[i]
		if a.CreatedAt > b.CreatedAt || a.CreatedAt == b.CreatedAt && a.ID >= b.ID {
			t.Errorf("anchors out of order at %d", i)
		}
	}
	for i := 1; i < len(ex.Triples); i++ {
		a, b := ex.Triples[i-1], ex.Triples[i]
		if a.CreatedAt > b.CreatedAt || a.CreatedAt == b.CreatedAt && a.ID >= b.ID {
			t.Errorf("triples out of order at %d", i)
		}
	}

	again, err := s.Export(context.Background(), sess.ID, ExporterServer)
	if err != nil {
		t.Fatal(err)
	}
	x, _ := json.Marshal(ex)
	y, _ := json.Marshal(again)
	if string(x) != string(y) {
		t.Error("two exports of the same session differ")
	}
}

func TestExportGenerator(t *testing.T) {
	g := generator([]Observation{
		{ServerVersion: "0.17.6", DrakkarVersion: "drakkar 0.9.0"},
		{ServerVersion: "0.17.5", DrakkarVersion: "drakkar 0.8.2"},
		{ServerVersion: "0.17.6", DrakkarVersion: "drakkar 0.9.0"},
		{},
	})
	if strings.Join(g.ServerVersions, ",") != "0.17.5,0.17.6" || strings.Join(g.DrakkarVersions, ",") != "drakkar 0.8.2,drakkar 0.9.0" {
		t.Errorf("generator = %+v", g)
	}
	if empty := generator(nil); empty.ServerVersions == nil || empty.DrakkarVersions == nil {
		t.Errorf("generator of no observation = %+v, want empty lists", empty)
	}
	if c := (&Export{}).Counts(); c != (Counts{}) {
		t.Errorf("counts of an empty export = %+v", c)
	}
}

func TestExportedByIsTheNamePassed(t *testing.T) {
	s := openTest(t)
	sess := start(t, s, "a")
	observeAs(t, s, "0.17.6", sampleAPK)
	observeAs(t, s, "0.17.5", sampleAPK)
	ctx := context.Background()
	for _, by := range []Exporter{ExporterServer, ExporterViewer} {
		want := ExportedBy{Name: string(by), Version: version.Version}
		ex, err := s.Export(ctx, sess.ID, by)
		if err != nil {
			t.Fatal(err)
		}
		if ex.Generator.ExportedBy != want || strings.Join(ex.Generator.ServerVersions, ",") != "0.17.5,0.17.6" {
			t.Errorf("export by %s: generator = %+v", by, ex.Generator)
		}
		raw, _ := json.Marshal(ex.Generator)
		if !strings.Contains(string(raw), `"server_versions":["0.17.5","0.17.6"]`) || !strings.Contains(string(raw), `"exported_by":{"name":"`+string(by)+`"`) {
			t.Errorf("generator JSON = %s", raw)
		}
		an, err := s.Annotations(ctx, sess.ID, by)
		if err != nil {
			t.Fatal(err)
		}
		if an.Generator.ExportedBy != want {
			t.Errorf("annotations by %s: generator = %+v", by, an.Generator)
		}
	}
	if _, err := s.Export(ctx, sess.ID, ""); err == nil {
		t.Error("an export named no exporter and was written anyway")
	}
	if _, err := s.Annotations(ctx, sess.ID, "ida"); err == nil {
		t.Error("annotations accepted an unknown exporter")
	}
}

func TestExportOfAnUnknownSession(t *testing.T) {
	s := openTest(t)
	if _, err := s.Export(context.Background(), "nope", ExporterServer); err == nil {
		t.Error("an unknown session was exported")
	}
}

func TestAnnotationsLeaveOutRetractionsAndClaimsWithoutAnchor(t *testing.T) {
	s := openTest(t)
	sess := start(t, s, "a")
	obs := observe(t, s)
	ctx := context.Background()
	anchored := claim(t, s, ClaimInput{Text: "JNI_OnLoad registers the natives", Kind: KindFact, Supports: []string{obs}, Anchors: []AnchorInput{nativeAnchor(obs, "0x1a2b0")}})
	kept := claim(t, s, ClaimInput{Text: "the receiver starts the service", Kind: KindInference, Supports: []string{obs}, Confidence: "medium", Anchors: []AnchorInput{javaAnchor(obs)}})
	claim(t, s, ClaimInput{Text: "no anchor here", Kind: KindInference, DerivesFrom: []string{kept.ID}})
	if _, err := s.Retract(ctx, testOwner, sessionOf(s), anchored.ID, "wrong function"); err != nil {
		t.Fatal(err)
	}

	an, err := s.Annotations(ctx, sess.ID, ExporterServer)
	if err != nil {
		t.Fatal(err)
	}
	if an.Format != AnnotationsFormat || an.FormatVersion != FormatVersion || an.ImageBaseAssumed != "0x0" || an.Session.ID != sess.ID {
		t.Errorf("header = %+v", an)
	}
	if len(an.Annotations) != 2 {
		t.Fatalf("annotations = %+v, want the two anchored claims", an.Annotations)
	}
	status := map[string]string{}
	for _, a := range an.Annotations {
		if a.ClaimKind == KindRetraction || a.Text == "no anchor here" {
			t.Errorf("annotation for %+v", a)
		}
		status[a.ClaimID] = a.Status
		if a.Anchor.ClaimID != a.ClaimID || a.Anchor.ID == "" || a.Label == "" {
			t.Errorf("annotation = %+v", a)
		}
		if strings.Join(a.Anchor.HashesVerified, ",") != "apk_sha256" {
			t.Errorf("annotation of %s: hashes_verified = %q", a.ClaimID, a.Anchor.HashesVerified)
		}
	}
	if status[anchored.ID] != StatusRetracted || status[kept.ID] != StatusActive {
		t.Errorf("statuses = %v", status)
	}
}

func TestAnnotationTargetsAreDeduplicatedAndOrdered(t *testing.T) {
	s := openTest(t)
	sess := start(t, s, "a")
	obs := observe(t, s)
	for _, addr := range []string{"0x10", "0x20"} {
		claim(t, s, ClaimInput{Text: "native " + addr, Kind: KindFact, Supports: []string{obs}, Anchors: []AnchorInput{nativeAnchor(obs, addr), javaAnchor(obs), resourceAnchor(obs)}})
	}
	an, err := s.Annotations(context.Background(), sess.ID, ExporterServer)
	if err != nil {
		t.Fatal(err)
	}
	want := []Target{
		{Kind: TargetAPK, SHA256: shaAPK},
		{Kind: TargetDEX, SHA256: shaDEX, PathInAPK: "classes.dex"},
		{Kind: TargetELF, SHA256: shaELF, PathInAPK: "lib/arm64-v8a/libx.so", Arch: "arm64-v8a"},
	}
	sort.Slice(want, func(i, j int) bool { return want[i].SHA256 < want[j].SHA256 })
	if len(an.Targets) != len(want) {
		t.Fatalf("targets = %+v, want %+v", an.Targets, want)
	}
	for i := range want {
		if an.Targets[i] != want[i] {
			t.Errorf("targets[%d] = %+v, want %+v", i, an.Targets[i], want[i])
		}
	}
	if len(an.Annotations) != 6 {
		t.Errorf("%d annotations, want one per (claim, anchor)", len(an.Annotations))
	}
}

func TestAnnotationTargetOfARawELFHasNoPathInAPK(t *testing.T) {
	a := Anchor{ID: "1", ClaimID: "c", AnchorInput: AnchorInput{Kind: AnchorNative, ELF: "/samples/libx.so", ELFSHA256: shaELF, Arch: "aarch64", Address: "0x10"}}
	ts := anchorTargets(a)
	if len(ts) != 1 || ts[0] != (Target{Kind: TargetELF, SHA256: shaELF, Arch: "aarch64"}) {
		t.Errorf("targets = %+v", ts)
	}
}

func TestAnnotationOrder(t *testing.T) {
	apk, dex, elf := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	native := func(id, addr, at string) Anchor {
		return Anchor{ID: id, ClaimID: "c" + id, CreatedAt: at, AnchorInput: AnchorInput{Kind: AnchorNative, ELFSHA256: elf, Address: addr}}
	}
	java := func(id, class, method string, off *int64, at string) Anchor {
		return Anchor{ID: id, ClaimID: "c" + id, CreatedAt: at, AnchorInput: AnchorInput{Kind: AnchorJava, DEXSHA256: dex, Class: class, Method: method, Offset: off}}
	}
	one, two := int64(1), int64(2)
	anchors := []Anchor{
		native("n1", "0x1000", "t1"),
		native("n2", "0x200", "t1"),
		native("n3", "0x30", "t2"),
		native("n4", "0x30", "t1"),
		java("j1", "Lb;", "a()V", nil, "t1"),
		java("j2", "La;", "b()V", &two, "t1"),
		java("j3", "La;", "b()V", &one, "t1"),
		java("j4", "La;", "b()V", nil, "t1"),
		java("j5", "La;", "a()V", nil, "t1"),
		{ID: "r1", ClaimID: "cr1", CreatedAt: "t1", AnchorInput: AnchorInput{Kind: AnchorResource, APKSHA256: apk, Entry: "res/b"}},
		{ID: "r2", ClaimID: "cr2", CreatedAt: "t1", AnchorInput: AnchorInput{Kind: AnchorResource, APKSHA256: apk, Entry: "res/a"}},
	}
	ex := &Export{Anchors: anchors}
	for _, a := range anchors {
		ex.Claims = append(ex.Claims, Claim{ID: a.ClaimID, Kind: KindFact, Text: a.ID, Status: StatusActive})
	}
	an, err := BuildAnnotations(ex, ExporterViewer)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range an.Annotations {
		got = append(got, a.Anchor.ID)
	}
	// By target SHA-256 (apk aaaa…, dex bbbb…, elf cccc…), then by numeric
	// address, by class, method and offset, or by entry, then by created_at.
	want := "r2 r1 j5 j4 j3 j2 j1 n4 n3 n2 n1"
	if strings.Join(got, " ") != want {
		t.Errorf("order = %s, want %s", strings.Join(got, " "), want)
	}
}

func TestLabel(t *testing.T) {
	if got := Label("  short\n\ttext "); got != "short text" {
		t.Errorf("Label = %q", got)
	}
	long := strings.Repeat("word ", 30)
	got := Label(long)
	if n := utf8.RuneCountInString(got); n > LabelMax {
		t.Errorf("label of %d characters", n)
	}
	if !strings.HasSuffix(got, "…") || strings.HasSuffix(got, " …") {
		t.Errorf("label %q is not cut cleanly", got)
	}
	if body := strings.TrimSuffix(got, "…"); !strings.HasPrefix(long, body+" ") {
		t.Errorf("label %q is not cut on a word boundary", got)
	}
	if got := Label(strings.Repeat("é", 200)); utf8.RuneCountInString(got) != LabelMax {
		t.Errorf("a single long word gives %d characters, want %d", utf8.RuneCountInString(got), LabelMax)
	}
	exact := strings.Repeat("x", LabelMax)
	if got := Label(exact); got != exact {
		t.Errorf("a text of exactly %d characters was cut: %q", LabelMax, got)
	}
}

func TestExportPathsSitNextToTheDatabase(t *testing.T) {
	db := filepath.Join("/", "data", "muninn.db")
	if got := ExportPath(db, "abc"); got != filepath.Join("/", "data", "export-abc.json") {
		t.Errorf("ExportPath = %s", got)
	}
	if got := AnnotationsPath(db, "abc"); got != filepath.Join("/", "data", "annotations-abc.json") {
		t.Errorf("AnnotationsPath = %s", got)
	}
}
