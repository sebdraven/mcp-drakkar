package service

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The shape of a --dex-xrefs report: a method target whose refs Drakkar cut,
// one of them through an interface; a string target with one ref; a method
// target and a string target without any ref.
const dexXrefsReportBody = `{"input": {"path": "/a.apk", "sha256": "` + emptySHA256 + `"},
 "dexes": [{"dex": "classes.dex", "dex_sha256": "` + dexSHA256 + `"}, {"dex": "classes2.dex", "dex_sha256": "` + emptySHA256 + `"}],
 "classes_skipped": 1, "methods_undecoded": 2,
 "errors": ["classes3.dex : en-tête invalide"],
 "targets": [
  {"kind": "method", "target": "Lcom/x/Api;->send(Ljava/lang/String;)V", "refs_total": 3, "truncated": true,
   "refs": [
    {"dex": "classes.dex", "dex_sha256": "` + dexSHA256 + `", "class": "Lcom/x/Main;", "method": "onCreate(Landroid/os/Bundle;)V", "offset": 18, "opcode": "invoke-interface", "match": "via_interface", "referenced": "Lcom/x/ApiImpl;->send(Ljava/lang/String;)V", "value": null},
    {"dex": "classes2.dex", "dex_sha256": "` + emptySHA256 + `", "class": "Lcom/x/Sync;", "method": "run()V", "offset": 6, "opcode": "invoke-virtual", "match": "via_interface", "referenced": "Lcom/x/ApiImpl;->send(Ljava/lang/String;)V", "value": null}
   ]},
  {"kind": "string", "target": "http://", "refs_total": 1, "truncated": false,
   "refs": [
    {"dex": "classes.dex", "dex_sha256": "` + dexSHA256 + `", "class": "Lcom/x/Net;", "method": "<clinit>()V", "offset": 4, "opcode": "const-string", "match": "string", "referenced": null, "value": "http://c2.example/gate"}
   ]},
  {"kind": "method", "target": "Lcom/x/Y;->unused", "refs_total": 0, "truncated": false, "refs": []},
  {"kind": "string", "target": "-secret", "refs_total": 0, "truncated": false, "refs": []}
 ]}`

func finishDexXrefsFixture(t *testing.T, body string, maxRows int, in DexXrefsInput) *Envelope {
	t.Helper()
	s, _ := testService(t)
	env := &Envelope{}
	if err := s.finishDexXrefs(env, writeReport(t, body), maxRows, in); err != nil {
		t.Fatal(err)
	}
	return env
}

func TestDexXrefsArgv(t *testing.T) {
	two := 2
	for name, c := range map[string]struct {
		in   DexXrefsInput
		want []string
	}{
		"one method, name alone": {
			DexXrefsInput{Methods: []string{"Lcom/x/Y;->a"}},
			[]string{"/a.apk", "--dex-xrefs", "--dex-xrefs-method=Lcom/x/Y;->a"},
		},
		"method with descriptor": {
			DexXrefsInput{Methods: []string{"Lcom/x/Y;->a(Ljava/lang/String;)V"}},
			[]string{"/a.apk", "--dex-xrefs", "--dex-xrefs-method=Lcom/x/Y;->a(Ljava/lang/String;)V"},
		},
		"one option per method": {
			DexXrefsInput{Methods: []string{"Lcom/x/Y;->a", "Lcom/x/Z;-><init>()V"}},
			[]string{"/a.apk", "--dex-xrefs", "--dex-xrefs-method=Lcom/x/Y;->a", "--dex-xrefs-method=Lcom/x/Z;-><init>()V"},
		},
		"strings, one starting with -": {
			DexXrefsInput{Strings: []string{"http://", "-secret"}},
			[]string{"/a.apk", "--dex-xrefs", "--dex-xrefs-string=http://", "--dex-xrefs-string=-secret"},
		},
		"hierarchy": {
			DexXrefsInput{Methods: []string{"Lcom/x/Y;->a"}, Hierarchy: true},
			[]string{"/a.apk", "--dex-xrefs", "--dex-xrefs-method=Lcom/x/Y;->a", "--dex-xrefs-hierarchy"},
		},
		"max": {
			DexXrefsInput{Strings: []string{"http"}, Max: &two},
			[]string{"/a.apk", "--dex-xrefs", "--dex-xrefs-string=http", "--dex-xrefs-max=2"},
		},
		"everything": {
			DexXrefsInput{Methods: []string{"Lcom/x/Y;->a(I)V"}, Strings: []string{"-x"}, Hierarchy: true, Max: &two},
			[]string{"/a.apk", "--dex-xrefs", "--dex-xrefs-method=Lcom/x/Y;->a(I)V", "--dex-xrefs-string=-x",
				"--dex-xrefs-hierarchy", "--dex-xrefs-max=2"},
		},
	} {
		argv, err := dexXrefsArgs("/a.apk", "/out/report.json", c.in).Argv()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := append(c.want, "--format=json", "--json-out=/out/report.json")
		if strings.Join(argv, "\x00") != strings.Join(want, "\x00") {
			t.Errorf("%s: argv = %q, want %q", name, argv, want)
		}
	}
}

func TestDexXrefsRefusesBadFormsBeforeDrakkarRuns(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	stubDrakkar(t, "touch '"+marker+"'\nexit 1\n")
	s, base := testService(t)
	apk := filepath.Join(base, "a.apk")
	negative := -1
	str := []string{"http"}

	for name, in := range map[string]DexXrefsInput{
		"no target":            {Path: apk},
		"empty lists":          {Path: apk, Methods: []string{}, Strings: []string{}},
		"empty method":         {Path: apk, Methods: []string{""}},
		"method without arrow": {Path: apk, Methods: []string{"Lcom/x/Y;a"}},
		"dotted class":         {Path: apk, Methods: []string{"com.x.Y->a"}},
		"method without name":  {Path: apk, Methods: []string{"Lcom/x/Y;->"}},
		"method with space":    {Path: apk, Methods: []string{"Lcom/x/Y;->a (I)V"}},
		"empty string":         {Path: apk, Strings: []string{""}},
		"negative max":         {Path: apk, Strings: str, Max: &negative},
		"no path":              {Strings: str},
		"relative path":        {Path: "a.apk", Strings: str},
	} {
		if _, err := s.DexXrefs(context.Background(), in); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("drakkar ran although every call should have been refused first")
	}

	err := checkDexXrefs(DexXrefsInput{Hierarchy: true})
	if err == nil || !strings.Contains(err.Error(), "at least one target") {
		t.Errorf("without target: err = %v", err)
	}
	for name, in := range map[string]DexXrefsInput{
		"name alone":         {Methods: []string{"Lcom/x/Y;->a"}},
		"name and signature": {Methods: []string{"Lcom/x/Y;->a(Ljava/lang/String;)V"}},
		"constructor":        {Methods: []string{"Lcom/x/Y$1;-><init>()V"}},
		"string only":        {Strings: []string{"-secret"}},
		"both":               {Methods: []string{"LY;->b"}, Strings: []string{"a b"}},
	} {
		if err := checkDexXrefs(in); err != nil {
			t.Errorf("%s was refused: %v", name, err)
		}
	}
}

func TestDexXrefsShapesHeadAndRefs(t *testing.T) {
	env := finishDexXrefsFixture(t, dexXrefsReportBody, 50, DexXrefsInput{Methods: []string{"Lcom/x/Api;->send(Ljava/lang/String;)V", "Lcom/x/Y;->unused"}, Strings: []string{"http://", "-secret"}})
	head := env.Result.(map[string]any)
	if input := head["input"].(map[string]any); input["path"] != "/a.apk" || input["sha256"] != emptySHA256 {
		t.Errorf("input = %v", input)
	}
	if head["classes_skipped"] != float64(1) || head["methods_undecoded"] != float64(2) {
		t.Errorf("head = %v", head)
	}
	dexes := head["dexes"].([]any)
	if len(dexes) != 2 || dexes[0].(map[string]any)["dex_sha256"] != dexSHA256 || dexes[1].(map[string]any)["dex"] != "classes2.dex" {
		t.Errorf("dexes = %v", dexes)
	}
	targets := head["targets"].([]any)
	if len(targets) != 4 {
		t.Fatalf("targets = %v", targets)
	}
	first := targets[0].(map[string]any)
	if first["kind"] != "method" || first["target"] != "Lcom/x/Api;->send(Ljava/lang/String;)V" || first["refs_total"] != float64(3) || first["truncated"] != true {
		t.Errorf("targets[0] = %v", first)
	}
	if _, present := first["refs"]; present {
		t.Error("refs came back in the head")
	}

	refs := env.Tails["refs"]
	if refs.Total != 3 || refs.Truncated {
		t.Fatalf("refs tail = %+v", refs)
	}
	viaInterface := refs.Items[0].(map[string]any)
	if viaInterface["match"] != "via_interface" || viaInterface["target"] != "Lcom/x/Api;->send(Ljava/lang/String;)V" ||
		viaInterface["class"] != "Lcom/x/Main;" || viaInterface["method"] != "onCreate(Landroid/os/Bundle;)V" ||
		viaInterface["dex"] != "classes.dex" || viaInterface["dex_sha256"] != dexSHA256 ||
		viaInterface["offset"] != float64(18) || viaInterface["opcode"] != "invoke-interface" ||
		viaInterface["referenced"] != "Lcom/x/ApiImpl;->send(Ljava/lang/String;)V" {
		t.Errorf("refs[0] = %v", viaInterface)
	}
	if v, present := viaInterface["value"]; !present || v != nil {
		t.Errorf("value is null in the report: %v, %v", v, present)
	}
	str := refs.Items[2].(map[string]any)
	if str["match"] != "string" || str["target"] != "http://" || str["value"] != "http://c2.example/gate" || str["method"] != "<clinit>()V" || str["opcode"] != "const-string" {
		t.Errorf("refs[2] = %v", str)
	}
	if e := env.Tails["errors"]; e.Total != 1 || e.Items[0] != "classes3.dex : en-tête invalide" {
		t.Errorf("errors = %+v", e)
	}

	notes := strings.Join(env.Notes, "\n")
	if !strings.Contains(notes, "refs of method target Lcom/x/Api;->send(Ljava/lang/String;)V: Drakkar kept 2 of 3 (exact total)") {
		t.Errorf("no note for the refs Drakkar cut: %q", env.Notes)
	}
	if !strings.Contains(notes, "no ref to method target Lcom/x/Y;->unused (hierarchy was not set") {
		t.Errorf("no note for the method target without ref: %q", env.Notes)
	}
	if !strings.Contains(notes, "no ref to string target -secret: reflection, invoke-custom and calls from native code escape the mode") {
		t.Errorf("no note for the string target without ref: %q", env.Notes)
	}
	for _, n := range []string{"refs of string target", "no ref to method target Lcom/x/Api", "no ref to string target http://"} {
		if strings.Contains(notes, n) {
			t.Errorf("unexpected %q in %q", n, notes)
		}
	}
}

func TestDexXrefsRefsAreCutAtMaxRowsWithExactTotals(t *testing.T) {
	env := finishDexXrefsFixture(t, dexXrefsReportBody, 1, DexXrefsInput{Strings: []string{"http://"}})
	if refs := env.Tails["refs"]; refs.Total != 3 || refs.Returned != 1 || !refs.Truncated {
		t.Errorf("refs tail = %+v; total counts the report's items", refs)
	}
	first := env.Result.(map[string]any)["targets"].([]any)[0].(map[string]any)
	if first["refs_total"] != float64(3) {
		t.Errorf("max_rows changed Drakkar's total: %v", first)
	}
}

func TestDexXrefsHierarchyHintOnlyWithoutHierarchy(t *testing.T) {
	env := finishDexXrefsFixture(t, dexXrefsReportBody, 50, DexXrefsInput{Methods: []string{"Lcom/x/Y;->unused"}, Hierarchy: true})
	notes := strings.Join(env.Notes, "\n")
	if !strings.Contains(notes, "no ref to method target Lcom/x/Y;->unused:") || strings.Contains(notes, "hierarchy was not set") {
		t.Errorf("notes = %q", env.Notes)
	}
}

func TestDexXrefsReportWithoutTarget(t *testing.T) {
	const body = `{"input": {"path": "/a.apk", "sha256": "` + emptySHA256 + `"}, "dexes": [], "classes_skipped": 0, "methods_undecoded": 0,
 "errors": ["aucun DEX lisible"]}`
	env := finishDexXrefsFixture(t, body, 50, DexXrefsInput{Strings: []string{"http"}})
	head := env.Result.(map[string]any)
	if targets := head["targets"].([]any); len(targets) != 0 {
		t.Errorf("targets = %v", targets)
	}
	if refs := env.Tails["refs"]; refs.Total != 0 || len(refs.Items) != 0 {
		t.Errorf("refs tail = %+v", refs)
	}
	if e := env.Tails["errors"]; e.Total != 1 || e.Items[0] != "aucun DEX lisible" {
		t.Errorf("errors = %+v", e)
	}
	if notes := strings.Join(env.Notes, "\n"); !strings.Contains(notes, "holds no target") || strings.Contains(notes, "no ref to") {
		t.Errorf("notes = %q", env.Notes)
	}
}

func dexXrefsCall(s *Service, apk, out string) (*Envelope, error) {
	return s.DexXrefs(context.Background(), DexXrefsInput{Path: apk, Strings: []string{"http"}, OutDir: out})
}

func TestDexXrefsUnknownModeQuotesDrakkar(t *testing.T) {
	notes := refusedBy(t, "error: unexpected argument '--dex-xrefs' found", 2, dexXrefsReportBody, dexXrefsCall)
	if !strings.Contains(notes, "does not know --dex-xrefs: it predates the mode") {
		t.Errorf("notes = %q", notes)
	}
}

func TestDexXrefsUnknownOptionQuotesDrakkar(t *testing.T) {
	notes := refusedBy(t, "error: unexpected argument '--dex-xrefs-string' found", 2, dexXrefsReportBody, dexXrefsCall)
	if !strings.Contains(notes, "does not know --dex-xrefs-string: it knows the --dex-xrefs mode but not this option") {
		t.Errorf("notes = %q", notes)
	}
}

func TestLegendDexXrefs(t *testing.T) {
	stubDrakkar(t, "echo 'DEX XREFS LEGEND'\n")
	s, _ := testService(t)
	env, err := s.Legend(context.Background(), LegendInput{Topic: "dex_xrefs"})
	if err != nil {
		t.Fatal(err)
	}
	argv := env.Drakkar.Argv[1:]
	if strings.Join(argv, " ") != "--legend --dex-xrefs" {
		t.Errorf("argv = %q", argv)
	}
	if text := env.Result.(map[string]any)["text"]; !strings.Contains(text.(string), "DEX XREFS LEGEND") {
		t.Errorf("text = %v", text)
	}
}
