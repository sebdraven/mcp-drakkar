package muninn

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// sampleAPK is the file observe passes to drakkar; shaAPK is its hash. shaDEX
// and shaELF stand for entries inside it, which no observation hashes.
var (
	sampleAPK = []byte("the sample apk")
	shaAPK    = sum(sampleAPK)
	shaDEX    = strings.Repeat("b", 64)
	shaELF    = strings.Repeat("c", 64)
)

func openTest(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "muninn.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// testOwner is the server process the helpers write as.
const testOwner = "test-owner"

// current holds, per test store, the session start last opened for testOwner.
var current sync.Map

func sessionOf(s *Store) string {
	v, _ := current.Load(s)
	id, _ := v.(string)
	return id
}

func start(t *testing.T, s *Store, title string) *Session {
	t.Helper()
	sess, _, err := s.StartSession(context.Background(), testOwner, "test", title)
	if err != nil {
		t.Fatal(err)
	}
	current.Store(s, sess.ID)
	return sess
}

// observe records an observation of sampleAPK, backed by a real envelope.json.
func observe(t *testing.T, s *Store) string {
	t.Helper()
	id, sums := observeFiles(t, s, sampleAPK)
	if sums[0] != shaAPK {
		t.Fatalf("the sample hashes to %s, not %s", sums[0], shaAPK)
	}
	return id
}

// observeFiles records an observation whose argv passes one file per content,
// and returns its id and the HashFile of each file.
func observeFiles(t *testing.T, s *Store, contents ...[]byte) (string, []string) {
	t.Helper()
	return observeAs(t, s, "test", contents...)
}

func observeAs(t *testing.T, s *Store, serverVersion string, contents ...[]byte) (string, []string) {
	t.Helper()
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	env := filepath.Join(out, EnvelopeFile)
	if err := os.WriteFile(env, []byte(`{"drakkar":{"complete":true}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	argv := []string{"/usr/local/bin/drakkar", "--strings"}
	sums := []string{}
	for i, c := range contents {
		p := filepath.Join(dir, fmt.Sprintf("sample-%d", i))
		if err := os.WriteFile(p, c, 0o644); err != nil {
			t.Fatal(err)
		}
		h, err := HashFile(p)
		if err != nil {
			t.Fatal(err)
		}
		argv = append(argv, p)
		sums = append(sums, h)
	}
	id, err := s.RecordObservation(context.Background(), ObservationInput{
		Owner:          testOwner,
		SessionID:      sessionOf(s),
		Tool:           "drakkar_strings",
		Argv:           argv,
		DrakkarVersion: "drakkar 0.9.0",
		ServerVersion:  serverVersion,
		Complete:       true,
		OutDir:         out,
		EnvelopePath:   env,
	})
	if err != nil || id == "" {
		t.Fatalf("observation not recorded: id=%q err=%v", id, err)
	}
	return id, sums
}

func claim(t *testing.T, s *Store, in ClaimInput) *Claim {
	t.Helper()
	c, err := s.AddClaim(context.Background(), testOwner, sessionOf(s), in)
	if err != nil {
		t.Fatalf("claim %+v refused: %v", in, err)
	}
	return c
}

// refused checks that err is a validation error naming every want.
func refused(t *testing.T, err error, want ...string) {
	t.Helper()
	var v *ValidationError
	if !errors.As(err, &v) {
		t.Fatalf("err = %v, want a validation error", err)
	}
	joined := strings.Join(v.Violations, "\n")
	for _, w := range want {
		if !strings.Contains(joined, w) {
			t.Errorf("violations do not mention %q:\n%s", w, joined)
		}
	}
}

func javaAnchor(obs string) AnchorInput {
	off := int64(4)
	return AnchorInput{Kind: AnchorJava, ObservationID: obs, Origin: OriginApp, APKSHA256: shaAPK,
		DEX: "classes.dex", DEXSHA256: shaDEX, Class: "Lcom/x/Y;", Method: "a(Ljava/lang/String;)V", Offset: &off}
}

func nativeAnchor(obs, addr string) AnchorInput {
	return AnchorInput{Kind: AnchorNative, ObservationID: obs, Origin: OriginThirdParty, APKSHA256: shaAPK,
		ELF: "lib/arm64-v8a/libx.so", ELFSHA256: shaELF, Arch: "arm64-v8a", Address: addr, Function: "0x1000"}
}

func resourceAnchor(obs string) AnchorInput {
	return AnchorInput{Kind: AnchorResource, ObservationID: obs, Origin: OriginUnknown, APKSHA256: shaAPK, Entry: "res/raw/payload.bin"}
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestFactNeedsAnObservation(t *testing.T) {
	s := openTest(t)
	start(t, s, "a")
	obs := observe(t, s)
	ctx := context.Background()

	_, err := s.AddClaim(ctx, testOwner, sessionOf(s), ClaimInput{Text: "the APK requests SEND_SMS", Kind: KindFact})
	refused(t, err, "kind=fact must cite at least one observation")

	c := claim(t, s, ClaimInput{Text: "the APK requests SEND_SMS", Kind: KindFact, Supports: []string{obs}, Confidence: "high"})
	if c.Status != StatusActive || len(c.Supports) != 1 || c.Supports[0] != obs {
		t.Errorf("claim = %+v", c)
	}
}

func TestFactCannotRestOnClaimsAlone(t *testing.T) {
	s := openTest(t)
	start(t, s, "a")
	obs := observe(t, s)
	base := claim(t, s, ClaimInput{Text: "x", Kind: KindFact, Supports: []string{obs}})
	_, err := s.AddClaim(context.Background(), testOwner, sessionOf(s), ClaimInput{Text: "y", Kind: KindFact, DerivesFrom: []string{base.ID}})
	refused(t, err, "kind=fact must cite at least one observation")
}

func TestInferenceAndConclusionNeedSupportOrDerivation(t *testing.T) {
	s := openTest(t)
	start(t, s, "a")
	obs := observe(t, s)
	base := claim(t, s, ClaimInput{Text: "base", Kind: KindFact, Supports: []string{obs}})

	for _, kind := range []string{KindInference, KindConclusion} {
		_, err := s.AddClaim(context.Background(), testOwner, sessionOf(s), ClaimInput{Text: "t", Kind: kind})
		refused(t, err, "kind="+kind+" must cite at least one observation in supports or one claim in derives_from")
		claim(t, s, ClaimInput{Text: "from an observation", Kind: kind, Supports: []string{obs}})
		claim(t, s, ClaimInput{Text: "from a claim", Kind: kind, DerivesFrom: []string{base.ID}})
	}
}

func TestHypothesisMayCiteNothing(t *testing.T) {
	s := openTest(t)
	start(t, s, "a")
	claim(t, s, ClaimInput{Text: "maybe a dropper", Kind: KindHypothesis, Confidence: "low"})
}

func TestKindConfidenceAndTextAreChecked(t *testing.T) {
	s := openTest(t)
	start(t, s, "a")
	_, err := s.AddClaim(context.Background(), testOwner, sessionOf(s), ClaimInput{Text: "  ", Kind: "guess", Confidence: "certain"})
	refused(t, err, "text is empty", `kind "guess"`, `confidence "certain"`)
}

func TestClaimNeedsAnOpenSessionOfItsOwner(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if _, err := s.AddClaim(ctx, testOwner, "", ClaimInput{Text: "x", Kind: KindHypothesis}); !errors.Is(err, ErrNoActiveSession) {
		t.Errorf("no session: err = %v", err)
	}
	sess := start(t, s, "a")
	if _, err := s.AddClaim(ctx, "another-owner", sess.ID, ClaimInput{Text: "x", Kind: KindHypothesis}); !errors.Is(err, ErrNotOwner) {
		t.Errorf("another owner: err = %v", err)
	}
	if _, err := s.AddClaim(ctx, "", sess.ID, ClaimInput{Text: "x", Kind: KindHypothesis}); !errors.Is(err, ErrNotOwner) {
		t.Errorf("no owner: err = %v", err)
	}
	if _, err := s.CloseSession(ctx, "another-owner", sess.ID); !errors.Is(err, ErrNotOwner) {
		t.Errorf("closing another owner's session: err = %v", err)
	}
	if _, err := s.CloseSession(ctx, testOwner, sess.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddClaim(ctx, testOwner, sess.ID, ClaimInput{Text: "x", Kind: KindHypothesis}); !errors.Is(err, ErrSessionClosed) {
		t.Errorf("session closed: err = %v", err)
	}
	if _, err := s.Retract(ctx, testOwner, sess.ID, "nope", "x"); !errors.Is(err, ErrSessionClosed) {
		t.Errorf("retraction in a closed session: err = %v", err)
	}
	if _, err := s.CloseSession(ctx, testOwner, sess.ID); !errors.Is(err, ErrSessionClosed) {
		t.Errorf("closing twice: err = %v", err)
	}
	if _, err := s.CloseSession(ctx, testOwner, ""); !errors.Is(err, ErrNoActiveSession) {
		t.Errorf("closing with no session: err = %v", err)
	}
}

func TestUnknownIdsAreRefused(t *testing.T) {
	s := openTest(t)
	start(t, s, "a")
	_, err := s.AddClaim(context.Background(), testOwner, sessionOf(s), ClaimInput{
		Text:        "x",
		Kind:        KindInference,
		Supports:    []string{"00000000-0000-4000-8000-000000000000"},
		DerivesFrom: []string{"11111111-1111-4111-8111-111111111111"},
	})
	refused(t, err, `supports[0]: no observation "00000000-0000-4000-8000-000000000000"`, `derives_from[0]: no claim "11111111-1111-4111-8111-111111111111"`)
}

func TestIdsOfAnotherSessionAreRefused(t *testing.T) {
	s := openTest(t)
	first := start(t, s, "first")
	obs := observe(t, s)
	c := claim(t, s, ClaimInput{Text: "x", Kind: KindFact, Supports: []string{obs}})
	start(t, s, "second")

	_, err := s.AddClaim(context.Background(), testOwner, sessionOf(s), ClaimInput{
		Text:        "y",
		Kind:        KindInference,
		Supports:    []string{obs},
		DerivesFrom: []string{c.ID},
		Anchors:     []AnchorInput{javaAnchor(obs)},
	})
	refused(t, err,
		"supports[0]: observation "+obs+" belongs to session "+first.ID,
		"derives_from[0]: claim "+c.ID+" belongs to session "+first.ID,
		"anchors[0]: observation "+obs+" belongs to session "+first.ID)
}

func TestDuplicateCitationIsRefused(t *testing.T) {
	s := openTest(t)
	start(t, s, "a")
	obs := observe(t, s)
	_, err := s.AddClaim(context.Background(), testOwner, sessionOf(s), ClaimInput{Text: "x", Kind: KindFact, Supports: []string{obs, obs}})
	refused(t, err, "supports[1]: observation "+obs+" is cited twice")
}

func TestAnchors(t *testing.T) {
	s := openTest(t)
	start(t, s, "a")
	obs := observe(t, s)

	mod := func(a AnchorInput, f func(*AnchorInput)) AnchorInput { f(&a); return a }
	upper := strings.ToUpper(shaDEX)

	accepted := []struct {
		name   string
		anchor AnchorInput
	}{
		{"java", javaAnchor(obs)},
		{"java without offset", mod(javaAnchor(obs), func(a *AnchorInput) { a.Offset = nil })},
		{"java constructor", mod(javaAnchor(obs), func(a *AnchorInput) { a.Method = "<init>([BI)V" })},
		{"java array parameters", mod(javaAnchor(obs), func(a *AnchorInput) { a.Method = "b([[Ljava/lang/Object;J)[B" })},
		{"native", nativeAnchor(obs, "0x1a2b0")},
		{"resource", resourceAnchor(obs)},
	}
	for _, tc := range accepted {
		if _, err := s.AddClaim(context.Background(), testOwner, sessionOf(s), ClaimInput{Text: tc.name, Kind: KindFact, Supports: []string{obs}, Anchors: []AnchorInput{tc.anchor}}); err != nil {
			t.Errorf("%s: refused: %v", tc.name, err)
		}
	}

	cases := []struct {
		name   string
		anchor AnchorInput
		want   string
	}{
		{"java without dex_sha256", mod(javaAnchor(obs), func(a *AnchorInput) { a.DEXSHA256 = "" }), "dex_sha256 is required for a java anchor"},
		{"java with a truncated dex_sha256", mod(javaAnchor(obs), func(a *AnchorInput) { a.DEXSHA256 = shaDEX[:16] }), "dex_sha256 must be a whole SHA-256"},
		{"java with an uppercase dex_sha256", mod(javaAnchor(obs), func(a *AnchorInput) { a.DEXSHA256 = upper }), "dex_sha256 must be a whole SHA-256"},
		{"java without apk_sha256", mod(javaAnchor(obs), func(a *AnchorInput) { a.APKSHA256 = "" }), "apk_sha256 may be omitted only for a raw DEX"},
		{"java without dex", mod(javaAnchor(obs), func(a *AnchorInput) { a.DEX = "" }), "dex is required for a java anchor"},
		{"java with a deobfuscated class", mod(javaAnchor(obs), func(a *AnchorInput) { a.Class = "com.x.Y" }), "is not a DEX class descriptor"},
		{"java with a bare method name", mod(javaAnchor(obs), func(a *AnchorInput) { a.Method = "onCreate" }), "is not a name followed by a DEX method descriptor"},
		{"java with a negative offset", mod(javaAnchor(obs), func(a *AnchorInput) { n := int64(-1); a.Offset = &n }), "offset -1 is negative"},
		{"java with an elf", mod(javaAnchor(obs), func(a *AnchorInput) { a.ELF = "lib/x.so" }), "elf does not belong to a java anchor"},
		{"native without elf_sha256", mod(nativeAnchor(obs, "0x10"), func(a *AnchorInput) { a.ELFSHA256 = "" }), "elf_sha256 is required for a native anchor"},
		{"native without arch", mod(nativeAnchor(obs, "0x10"), func(a *AnchorInput) { a.Arch = "" }), "arch is required for a native anchor"},
		{"native with a decimal address", nativeAnchor(obs, "4096"), "address must be a hex virtual address"},
		{"native with a bad function", mod(nativeAnchor(obs, "0x10"), func(a *AnchorInput) { a.Function = "sub_10" }), "function must be a hex virtual address"},
		{"native with a class", mod(nativeAnchor(obs, "0x10"), func(a *AnchorInput) { a.Class = "Lx;" }), "class does not belong to a native anchor"},
		{"resource without entry", mod(resourceAnchor(obs), func(a *AnchorInput) { a.Entry = "" }), "entry is required for a resource anchor"},
		{"unknown kind", mod(resourceAnchor(obs), func(a *AnchorInput) { a.Kind = "smali" }), `kind "smali" is not one of java, native, resource`},
		{"bad origin", mod(resourceAnchor(obs), func(a *AnchorInput) { a.Origin = "sdk" }), `origin "sdk" is not one of`},
		{"no observation", mod(resourceAnchor(obs), func(a *AnchorInput) { a.ObservationID = "" }), "observation_id is required"},
		{"unknown observation", mod(resourceAnchor(obs), func(a *AnchorInput) { a.ObservationID = "nope" }), `no observation "nope" exists`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.AddClaim(context.Background(), testOwner, sessionOf(s), ClaimInput{Text: "x", Kind: KindFact, Supports: []string{obs}, Anchors: []AnchorInput{tc.anchor}})
			refused(t, err, "anchors[0]: ", tc.want)
		})
	}
}

var (
	rawDEX = []byte("dex\n035\x00 a raw dex")
	rawELF = []byte("\x7fELF a raw elf")
)

func anchored(s *Store, obs string, a AnchorInput) (*Claim, error) {
	return s.AddClaim(context.Background(), testOwner, sessionOf(s), ClaimInput{Text: "x", Kind: KindFact, Supports: []string{obs}, Anchors: []AnchorInput{a}})
}

// verified returns the hashes_verified of the one anchor of a claim, as Export
// reads it back.
func verified(t *testing.T, s *Store, sessionID, claimID string) []string {
	t.Helper()
	ex, err := s.Export(context.Background(), sessionID, ExporterServer)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range ex.Anchors {
		if a.ClaimID == claimID {
			if a.HashesVerified == nil {
				t.Fatalf("anchor %s: hashes_verified is nil", a.ID)
			}
			return a.HashesVerified
		}
	}
	t.Fatalf("claim %s has no anchor", claimID)
	return nil
}

func wantVerified(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("hashes_verified = %q, want %q", got, want)
	}
}

func TestJavaAnchorInAnAPKIsVerifiedByTheAPK(t *testing.T) {
	s := openTest(t)
	sess := start(t, s, "a")
	obs := observe(t, s)
	c, err := anchored(s, obs, javaAnchor(obs))
	if err != nil {
		t.Fatal(err)
	}
	wantVerified(t, verified(t, s, sess.ID, c.ID), "apk_sha256")
}

func TestJavaAnchorWithAnAPKThatIsNotAnInputIsRefused(t *testing.T) {
	s := openTest(t)
	start(t, s, "a")
	obs := observe(t, s)
	other := strings.Repeat("d", 64)
	a := javaAnchor(obs)
	a.APKSHA256 = other
	_, err := anchored(s, obs, a)
	refused(t, err,
		"anchors[0]: apk_sha256 "+other+" is not the SHA-256 of a file input of observation "+obs,
		"whose inputs hash to ["+shaAPK+"]")
}

func TestJavaAnchorOfARawDEX(t *testing.T) {
	s := openTest(t)
	sess := start(t, s, "a")
	obs, sums := observeFiles(t, s, rawDEX)
	raw := javaAnchor(obs)
	raw.APKSHA256 = ""
	raw.DEX = "/samples/payload.dex"
	raw.DEXSHA256 = sums[0]
	c, err := anchored(s, obs, raw)
	if err != nil {
		t.Fatalf("raw DEX refused: %v", err)
	}
	wantVerified(t, verified(t, s, sess.ID, c.ID), "dex_sha256")

	raw.DEXSHA256 = shaDEX
	_, err = anchored(s, obs, raw)
	refused(t, err,
		"anchors[0]: dex_sha256 "+shaDEX+" is not the SHA-256 of a file input of observation "+obs,
		"whose inputs hash to ["+sums[0]+"]",
		"anchors[0]: apk_sha256 may be omitted only for a raw DEX passed to drakkar")
}

func TestInnerHashThatIsAlsoAnInputIsVerified(t *testing.T) {
	s := openTest(t)
	sess := start(t, s, "a")
	obs, sums := observeFiles(t, s, sampleAPK, rawDEX)
	a := javaAnchor(obs)
	a.DEXSHA256 = sums[1]
	c, err := anchored(s, obs, a)
	if err != nil {
		t.Fatal(err)
	}
	wantVerified(t, verified(t, s, sess.ID, c.ID), "apk_sha256", "dex_sha256")
}

func TestNativeAnchorOfARawELF(t *testing.T) {
	s := openTest(t)
	sess := start(t, s, "a")
	obs, sums := observeFiles(t, s, rawELF)
	raw := nativeAnchor(obs, "0x10")
	raw.APKSHA256 = ""
	raw.ELF = "/samples/libx.so"
	raw.ELFSHA256 = sums[0]
	c, err := anchored(s, obs, raw)
	if err != nil {
		t.Fatalf("raw ELF refused: %v", err)
	}
	wantVerified(t, verified(t, s, sess.ID, c.ID), "elf_sha256")

	raw.ELFSHA256 = shaELF
	_, err = anchored(s, obs, raw)
	refused(t, err, "anchors[0]: elf_sha256 "+shaELF+" is not the SHA-256 of a file input of observation "+obs)
}

func TestNativeAnchorInAnAPKLeavesTheELFHashUnverified(t *testing.T) {
	s := openTest(t)
	sess := start(t, s, "a")
	obs := observe(t, s)
	c, err := anchored(s, obs, nativeAnchor(obs, "0x1a2b0"))
	if err != nil {
		t.Fatalf("an ELF inside the APK was refused: %v", err)
	}
	wantVerified(t, verified(t, s, sess.ID, c.ID), "apk_sha256")
}

func TestResourceAnchorWithAnAPKThatIsNotAnInputIsRefused(t *testing.T) {
	s := openTest(t)
	start(t, s, "a")
	obs := observe(t, s)
	other := strings.Repeat("e", 64)
	a := resourceAnchor(obs)
	a.APKSHA256 = other
	_, err := anchored(s, obs, a)
	refused(t, err, "anchors[0]: apk_sha256 "+other+" is not the SHA-256 of a file input of observation "+obs)
}

func TestObservationWithoutInputCarriesNoAnchor(t *testing.T) {
	s := openTest(t)
	start(t, s, "a")
	obs, _ := observeFiles(t, s)
	noAPK := nativeAnchor(obs, "0x10")
	noAPK.APKSHA256 = ""
	for _, a := range []AnchorInput{javaAnchor(obs), nativeAnchor(obs, "0x10"), noAPK, resourceAnchor(obs)} {
		_, err := anchored(s, obs, a)
		refused(t, err, "anchors[0]: observation "+obs+" has no hashed file input (a directory or no file in its argv), so this anchor cannot be tied to a file: cite an observation of a single sample")
	}
	claim(t, s, ClaimInput{Text: "no anchor", Kind: KindFact, Supports: []string{obs}})
}

func TestRefusalListsEveryViolationAndStoresNothing(t *testing.T) {
	s := openTest(t)
	sess := start(t, s, "a")
	obs := observe(t, s)
	bad := nativeAnchor(obs, "0x10")
	bad.ELFSHA256 = ""
	_, err := s.AddClaim(context.Background(), testOwner, sessionOf(s), ClaimInput{
		Text:    "x",
		Kind:    KindFact,
		Anchors: []AnchorInput{bad},
		Triples: []TripleInput{{Subject: "a", Predicate: "", Object: "b"}},
	})
	var v *ValidationError
	if !errors.As(err, &v) || len(v.Violations) != 3 {
		t.Fatalf("err = %v, want three violations", err)
	}
	ex, err := s.Export(context.Background(), sess.ID, ExporterServer)
	if err != nil {
		t.Fatal(err)
	}
	if len(ex.Claims) != 0 || len(ex.Anchors) != 0 || len(ex.Triples) != 0 {
		t.Errorf("a refused claim left rows behind: %+v", ex.Counts())
	}
}

func TestRetraction(t *testing.T) {
	s := openTest(t)
	sess := start(t, s, "a")
	obs := observe(t, s)
	ctx := context.Background()
	c := claim(t, s, ClaimInput{Text: "the loader is packed", Kind: KindFact, Supports: []string{obs}})

	r, err := s.Retract(ctx, testOwner, sessionOf(s), c.ID, "the entropy was measured on the wrong entry")
	if err != nil {
		t.Fatal(err)
	}
	if r.Kind != KindRetraction || len(r.DerivesFrom) != 1 || r.DerivesFrom[0] != c.ID || r.Text != "the entropy was measured on the wrong entry" {
		t.Errorf("retraction = %+v", r)
	}

	ex, err := s.Export(ctx, sess.ID, ExporterServer)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]Claim{}
	for _, x := range ex.Claims {
		byID[x.ID] = x
	}
	if got := byID[c.ID]; got.Status != StatusRetracted || got.RetractedBy != r.ID {
		t.Errorf("retracted claim = %+v", got)
	}
	if got := byID[r.ID]; got.Status != StatusActive {
		t.Errorf("the retraction itself = %+v", got)
	}

	_, err = s.Retract(ctx, testOwner, sessionOf(s), c.ID, "again")
	refused(t, err, "is already retracted by "+r.ID)
	_, err = s.Retract(ctx, testOwner, sessionOf(s), r.ID, "undo")
	refused(t, err, "is itself a retraction")

	other := claim(t, s, ClaimInput{Text: "other", Kind: KindHypothesis})
	_, err = s.AddClaim(ctx, testOwner, sessionOf(s), ClaimInput{Text: "both", Kind: KindRetraction, DerivesFrom: []string{other.ID, c.ID}})
	refused(t, err, "must name exactly the one claim it retracts")
	_, err = s.AddClaim(ctx, testOwner, sessionOf(s), ClaimInput{Text: "with an anchor", Kind: KindRetraction, DerivesFrom: []string{other.ID}, Anchors: []AnchorInput{resourceAnchor(obs)}})
	refused(t, err, "kind=retraction carries no anchor")
}

func TestStoredRowsAreImmutable(t *testing.T) {
	s := openTest(t)
	start(t, s, "a")
	obs := observe(t, s)
	c := claim(t, s, ClaimInput{Text: "x", Kind: KindFact, Supports: []string{obs}, Anchors: []AnchorInput{resourceAnchor(obs)}})
	ctx := context.Background()
	for _, q := range []string{
		`UPDATE claims SET text = 'edited' WHERE id = '` + c.ID + `'`,
		`DELETE FROM claims WHERE id = '` + c.ID + `'`,
		`UPDATE observations SET exit_code = 1 WHERE id = '` + obs + `'`,
		`DELETE FROM observations WHERE id = '` + obs + `'`,
		`DELETE FROM claim_supports`,
		`UPDATE anchors SET entry = 'other'`,
		`DELETE FROM sessions`,
	} {
		if _, err := s.db.ExecContext(ctx, q); err == nil {
			t.Errorf("%s succeeded", q)
		}
	}
}

func TestStartClosesOnlyTheOwnersPreviousSession(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	first, closed, err := s.StartSession(ctx, testOwner, "test", "first")
	if err != nil || closed != nil {
		t.Fatalf("first: closed=%v err=%v", closed, err)
	}
	second, closed, err := s.StartSession(ctx, testOwner, "test", "second")
	if err != nil {
		t.Fatal(err)
	}
	if closed == nil || closed.ID != first.ID || closed.ClosedAt == "" {
		t.Errorf("starting a session closed %+v, want %s", closed, first.ID)
	}
	active, err := s.ActiveSessions(ctx)
	if err != nil || len(active) != 1 || active[0].ID != second.ID || active[0].OwnerLabel != "test" {
		t.Errorf("active = %+v, err %v", active, err)
	}
	if _, _, err := s.StartSession(ctx, testOwner, "test", "  "); err == nil {
		t.Error("an empty title was accepted")
	}
	if _, _, err := s.StartSession(ctx, "", "test", "no owner"); err == nil {
		t.Error("a session without owner was started")
	}
	list, err := s.Sessions(ctx)
	if err != nil || len(list) != 2 || list[0].ClosedAt == "" || list[1].ClosedAt != "" {
		t.Errorf("sessions = %+v, err %v", list, err)
	}
}

func TestNoObservationWithoutSession(t *testing.T) {
	s := openTest(t)
	dir := t.TempDir()
	env := filepath.Join(dir, EnvelopeFile)
	if err := os.WriteFile(env, []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	id, err := s.RecordObservation(context.Background(), ObservationInput{Tool: "drakkar_cert", OutDir: dir, EnvelopePath: env})
	if err != nil || id != "" {
		t.Errorf("id=%q err=%v, want nothing recorded", id, err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM observations`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d observation(s), err %v", n, err)
	}
}

func TestObservationHashesItsFiles(t *testing.T) {
	s := openTest(t)
	start(t, s, "a")
	base := t.TempDir()
	out := filepath.Join(base, "out")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(p, content string) string {
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	engine := write(filepath.Join(base, "drakkar"), "engine")
	apk := write(filepath.Join(base, "a.apk"), "the apk")
	dex := write(filepath.Join(base, "payload.dex"), "the dex")
	inside := write(filepath.Join(out, "previous.json"), "{}")
	env := write(filepath.Join(out, EnvelopeFile), `{"envelope":true}`)
	report := write(filepath.Join(out, "report.json"), `{"report":true}`)

	argv := []string{engine, apk, "--native-dex=" + dex, inside, base, filepath.Join(base, "missing.apk"), "relative.apk", "--native", apk}
	id, err := s.RecordObservation(context.Background(), ObservationInput{
		Owner:          testOwner,
		SessionID:      sessionOf(s),
		Tool:           "drakkar_native",
		Argv:           argv,
		DrakkarVersion: "drakkar 0.9.0",
		ServerVersion:  "test",
		ExitCode:       3,
		OutDir:         out,
		ReportPath:     report,
		EnvelopePath:   env,
	})
	if err != nil {
		t.Fatal(err)
	}
	o, err := s.Observation(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	want := []Input{
		{ArgvIndex: 1, Path: apk, SHA256: sum([]byte("the apk"))},
		{ArgvIndex: 2, Path: dex, SHA256: sum([]byte("the dex"))},
	}
	if len(o.Inputs) != len(want) {
		t.Fatalf("inputs = %+v, want %+v", o.Inputs, want)
	}
	for i := range want {
		if o.Inputs[i] != want[i] {
			t.Errorf("inputs[%d] = %+v, want %+v", i, o.Inputs[i], want[i])
		}
	}
	if o.EnvelopeSHA256 != sum([]byte(`{"envelope":true}`)) || o.ReportSHA256 != sum([]byte(`{"report":true}`)) {
		t.Errorf("envelope_sha256=%s report_sha256=%s", o.EnvelopeSHA256, o.ReportSHA256)
	}
	if len(o.EnvelopeSHA256) != 64 || len(o.ReportSHA256) != 64 {
		t.Error("a hash is not whole")
	}
	if strings.Join(o.Argv, "\x00") != strings.Join(argv, "\x00") || o.ExitCode != 3 || o.Complete {
		t.Errorf("observation = %+v", o)
	}
}

func TestEnvelopeIntegrity(t *testing.T) {
	s := openTest(t)
	start(t, s, "a")
	id := observe(t, s)
	ctx := context.Background()

	d, err := s.ObservationDetail(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if d.Integrity != IntegrityOK || string(d.Envelope) != `{"drakkar":{"complete":true}}` {
		t.Errorf("untouched: integrity=%s envelope=%s", d.Integrity, d.Envelope)
	}

	if err := os.WriteFile(d.EnvelopePath, []byte(`{"drakkar":{"complete":false}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if d, err = s.ObservationDetail(ctx, id); err != nil || d.Integrity != IntegrityMismatch || d.SHA256Now == d.Observation.EnvelopeSHA256 {
		t.Errorf("rewritten: %+v, err %v", d, err)
	}

	if err := os.Remove(d.EnvelopePath); err != nil {
		t.Fatal(err)
	}
	if d, err = s.ObservationDetail(ctx, id); err != nil || d.Integrity != IntegrityMissing || d.Envelope != nil {
		t.Errorf("removed: %+v, err %v", d, err)
	}

	if _, err := s.ObservationDetail(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown observation: err = %v", err)
	}
}

func TestReadOnlyStoreRefusesEveryWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "muninn.db")
	w, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	start(t, w, "a")
	obs := observe(t, w)

	r, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ctx := context.Background()

	if _, _, err := r.StartSession(ctx, testOwner, "test", "b"); !errors.Is(err, ErrReadOnly) {
		t.Errorf("StartSession: %v", err)
	}
	if _, err := r.CloseSession(ctx, testOwner, sessionOf(w)); !errors.Is(err, ErrReadOnly) {
		t.Errorf("CloseSession: %v", err)
	}
	if _, err := r.ResumeSession(ctx, testOwner, "test", sessionOf(w), true); !errors.Is(err, ErrReadOnly) {
		t.Errorf("ResumeSession: %v", err)
	}
	if _, err := r.AddClaim(ctx, testOwner, sessionOf(w), ClaimInput{Text: "x", Kind: KindFact, Supports: []string{obs}}); !errors.Is(err, ErrReadOnly) {
		t.Errorf("AddClaim: %v", err)
	}
	if _, err := r.RecordObservation(ctx, ObservationInput{}); !errors.Is(err, ErrReadOnly) {
		t.Errorf("RecordObservation: %v", err)
	}
	// Below the API too: the connection itself is read-only.
	for _, q := range []string{
		`INSERT INTO sessions (id, title, created_at) VALUES ('x', 'x', 'x')`,
		`CREATE TABLE intruder (x INTEGER)`,
		`DROP TRIGGER claims_no_update`,
	} {
		if _, err := r.db.ExecContext(ctx, q); err == nil {
			t.Errorf("%s succeeded on a read-only store", q)
		}
	}

	list, err := r.Sessions(ctx)
	if err != nil || len(list) != 1 || list[0].Counts.Observations != 1 {
		t.Errorf("read-only Sessions = %+v, err %v", list, err)
	}
	// The writer is still writing; the reader sees it.
	claim(t, w, ClaimInput{Text: "x", Kind: KindFact, Supports: []string{obs}})
	if list, err = r.Sessions(ctx); err != nil || list[0].Counts.Claims != 1 {
		t.Errorf("after a write: %+v, err %v", list, err)
	}
}

func TestUnknownSchemaVersionIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "muninn.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE schema_version SET version = 99`); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "schema version 99") {
		t.Errorf("Open: err = %v", err)
	}
	if _, err := OpenReadOnly(path); err == nil || !strings.Contains(err.Error(), "schema version 99") {
		t.Errorf("OpenReadOnly: err = %v", err)
	}
}

func TestForeignDatabaseIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "other.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE something (x INTEGER)`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "not a Muninn database") {
		t.Errorf("Open: err = %v", err)
	}
	if _, err := OpenReadOnly(path); err == nil {
		t.Error("OpenReadOnly accepted a database without schema_version")
	}
}

func TestPathMustBeAbsolute(t *testing.T) {
	if _, err := Open("muninn.db"); err == nil {
		t.Error("Open accepted a relative path")
	}
	if _, err := OpenReadOnly("muninn.db"); err == nil {
		t.Error("OpenReadOnly accepted a relative path")
	}
	if _, err := OpenReadOnly(filepath.Join(t.TempDir(), "absent.db")); err == nil {
		t.Error("OpenReadOnly accepted a file that does not exist")
	}
}

func TestIDsAreUUIDv4(t *testing.T) {
	for i := 0; i < 100; i++ {
		id := newID()
		if len(id) != 36 || id[14] != '4' || !strings.ContainsRune("89ab", rune(id[19])) {
			t.Fatalf("%s is not a UUID v4", id)
		}
	}
}
