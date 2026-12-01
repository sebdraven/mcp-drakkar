package service

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The shape of a --native --native-vcalls report over two ELFs: the first had
// its matches cut by Drakkar, one match jumping in the function itself and one
// through an outlined fragment, and carries an ELF-level counter this server
// does not know of; the second has no match.
const vcallsReportBody = `{"sha256": "abc", "elfs": [], "binding": [], "summary": {},
 "vcalls": [
  {"elf": "lib/arm64-v8a/libfoo.so", "matches_total": 3, "functions_total": 2, "truncated": true, "future_counter": 7,
   "functions": [
    {"fn_start": "0x1000", "fn_end": "0x1080", "bound": "symtab", "counts": [{"slot": "0x18", "calls": 1}]},
    {"fn_start": "0x2000", "fn_end": null, "bound": "eh_frame", "counts": [{"slot": "0x18", "calls": 1}, {"slot": "-0x8", "calls": 1}]}
   ],
   "matches": [
    {"fn_start": "0x1000", "fn_end": "0x1080", "call_addr": "0x1040", "jump_addr": null, "mnemonic": "blr", "target_reg": "x8", "slot": "0x18", "load_addr": "0x103c",
     "via_fragment": false, "load_in_fragment": false, "shared": false, "fragment_callers": null,
     "table_src": {"insn_addr": "0x1038", "base": "x0", "off": "0x0"}, "self_src": {"insn_addr": "0x1030", "base": "x19", "off": "0x10"}},
    {"fn_start": "0x2000", "fn_end": null, "call_addr": "0x2010", "jump_addr": "0x3008", "mnemonic": "br", "target_reg": "x16", "slot": "0x18", "load_addr": "0x3004",
     "via_fragment": true, "load_in_fragment": true, "shared": false, "fragment_callers": 2,
     "table_src": {"insn_addr": "0x3000", "base": "x0", "off": "0x0"}, "self_src": null}
   ]},
  {"elf": "lib/arm64-v8a/libbar.so", "matches_total": 0, "functions_total": 0, "truncated": false, "functions": [], "matches": []}
 ],
 "errors": ["vcalls * (lib/x86_64/libfoo.so) : machine x86_64 : AArch64 seulement"]}
`

func finishNativeVcallsFixture(t *testing.T, body string, maxRows int, in NativeVcallsInput) *Envelope {
	t.Helper()
	s, _ := testService(t)
	env := &Envelope{}
	if err := s.finishNativeVcalls(env, writeReport(t, body), maxRows, in); err != nil {
		t.Fatal(err)
	}
	return env
}

func TestNativeVcallsArgv(t *testing.T) {
	two, four := 2, 4
	for name, c := range map[string]struct {
		in   NativeVcallsInput
		want []string
	}{
		"slots only, elf omitted": {
			NativeVcallsInput{Slots: []string{"0x18"}},
			[]string{"/a.apk", "--native", "--native-vcalls=*", "--native-vcalls-slot=0x18"},
		},
		"negative slot": {
			NativeVcallsInput{Slots: []string{"-0x8", "18"}},
			[]string{"/a.apk", "--native", "--native-vcalls=*", "--native-vcalls-slot=-0x8,18"},
		},
		"elf named": {
			NativeVcallsInput{ELF: "lib/arm64-v8a/libfoo.so", Slots: []string{"18"}},
			[]string{"/a.apk", "--native", "--native-vcalls=lib/arm64-v8a/libfoo.so", "--native-vcalls-slot=18"},
		},
		"in": {
			NativeVcallsInput{Slots: []string{"18"}, In: []string{"1000", "0x2000"}},
			[]string{"/a.apk", "--native", "--native-vcalls=*", "--native-vcalls-slot=18", "--native-vcalls-in=1000,0x2000"},
		},
		"max": {
			NativeVcallsInput{Slots: []string{"18"}, Max: &two},
			[]string{"/a.apk", "--native", "--native-vcalls=*", "--native-vcalls-slot=18", "--native-vcalls-max=2"},
		},
		"fragment fanout": {
			NativeVcallsInput{Slots: []string{"18"}, FragmentFanout: &four},
			[]string{"/a.apk", "--native", "--native-vcalls=*", "--native-vcalls-slot=18", "--native-vcalls-fragment-fanout=4"},
		},
		"everything": {
			NativeVcallsInput{ELF: "lib/arm64-v8a/libfoo.so", Slots: []string{"0x18", "-0x8"}, In: []string{"1000"}, Max: &two, FragmentFanout: &four},
			[]string{"/a.apk", "--native", "--native-vcalls=lib/arm64-v8a/libfoo.so", "--native-vcalls-slot=0x18,-0x8",
				"--native-vcalls-in=1000", "--native-vcalls-max=2", "--native-vcalls-fragment-fanout=4"},
		},
	} {
		argv, err := nativeVcallsArgs("/a.apk", "/out/report.json", c.in).Argv()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := append(c.want, "--format=json", "--json-out=/out/report.json")
		if strings.Join(argv, "\x00") != strings.Join(want, "\x00") {
			t.Errorf("%s: argv = %q, want %q", name, argv, want)
		}
	}
}

func TestNativeVcallsRefusesBadFormsBeforeDrakkarRuns(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	stubDrakkar(t, "touch '"+marker+"'\nexit 1\n")
	s, base := testService(t)
	apk := filepath.Join(base, "a.apk")
	negative := -1
	var many, manyIn []string
	for i := 0; i <= maxVcallsSlots; i++ {
		many = append(many, fmt.Sprintf("%x", 8*i))
	}
	for i := 0; i <= maxVcallsAddresses; i++ {
		manyIn = append(manyIn, fmt.Sprintf("%x", 0x1000+4*i))
	}
	slot := []string{"18"}

	for name, in := range map[string]NativeVcallsInput{
		"no slots":                 {APK: apk},
		"empty slots":              {APK: apk, Slots: []string{}},
		"slot not hex":             {APK: apk, Slots: []string{"zz"}},
		"slot two signs":           {APK: apk, Slots: []string{"--8"}},
		"two in one slot":          {APK: apk, Slots: []string{"8,10"}},
		"17 slots":                 {APK: apk, Slots: many},
		"in not hex":               {APK: apk, Slots: slot, In: []string{"main"}},
		"65 in":                    {APK: apk, Slots: slot, In: manyIn},
		"negative max":             {APK: apk, Slots: slot, Max: &negative},
		"negative fragment_fanout": {APK: apk, Slots: slot, FragmentFanout: &negative},
		"relative apk":             {APK: "a.apk", Slots: slot},
	} {
		if _, err := s.NativeVcalls(context.Background(), in); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("drakkar ran although every call should have been refused first")
	}

	err := checkNativeVcalls(NativeVcallsInput{})
	if err == nil || !strings.Contains(err.Error(), "slots is required") {
		t.Errorf("without slots: err = %v", err)
	}
	// Drakkar drops duplicates before counting: -8 and -0x8 are one slot.
	if err := checkNativeVcalls(NativeVcallsInput{Slots: append(many[1:maxVcallsSlots], "-8", "-0x8")}); err != nil {
		t.Errorf("16 distinct slots were refused: %v", err)
	}
}

func TestNativeVcallsShapesTwoELFs(t *testing.T) {
	two := 2
	in := NativeVcallsInput{Slots: []string{"18", "-8"}, Max: &two}
	env := finishNativeVcallsFixture(t, vcallsReportBody, 50, in)
	heads := env.Result.(map[string]any)["vcalls"].([]any)
	if len(heads) != 2 {
		t.Fatalf("head = %v", env.Result)
	}
	first := heads[0].(map[string]any)
	if first["elf"] != "lib/arm64-v8a/libfoo.so" || first["matches_total"] != float64(3) || first["functions_total"] != float64(2) || first["truncated"] != true || first["future_counter"] != float64(7) {
		t.Errorf("head[0] = %v", first)
	}
	for _, k := range []string{"functions", "matches"} {
		if _, present := first[k]; present {
			t.Errorf("%s came back in the head", k)
		}
	}

	functions := env.Tails["functions"]
	if functions.Total != 2 || functions.Truncated {
		t.Fatalf("functions tail = %+v", functions)
	}
	f1 := functions.Items[1].(map[string]any)
	if f1["fn_start"] != "0x2000" || f1["elf"] != "lib/arm64-v8a/libfoo.so" || len(f1["counts"].([]any)) != 2 {
		t.Errorf("functions[1] = %v", f1)
	}

	matches := env.Tails["matches"]
	if matches.Total != 2 || matches.Truncated {
		t.Fatalf("matches tail = %+v", matches)
	}
	direct := matches.Items[0].(map[string]any)
	if jump, present := direct["jump_addr"]; !present || jump != nil {
		t.Errorf("jump_addr is null in the report: %v, %v", jump, present)
	}
	if direct["call_addr"] != "0x1040" || direct["mnemonic"] != "blr" || direct["elf"] != "lib/arm64-v8a/libfoo.so" {
		t.Errorf("matches[0] = %v", direct)
	}
	if src, ok := direct["self_src"].(map[string]any); !ok || src["base"] != "x19" || src["off"] != "0x10" {
		t.Errorf("self_src was dropped or changed: %v", direct)
	}
	viaFragment := matches.Items[1].(map[string]any)
	if viaFragment["call_addr"] != "0x2010" || viaFragment["jump_addr"] != "0x3008" || viaFragment["via_fragment"] != true || viaFragment["fragment_callers"] != float64(2) {
		t.Errorf("matches[1] = %v", viaFragment)
	}
	if src, ok := viaFragment["table_src"].(map[string]any); !ok || src["insn_addr"] != "0x3000" {
		t.Errorf("table_src was dropped or changed: %v", viaFragment)
	}
	if self, present := viaFragment["self_src"]; !present || self != nil {
		t.Errorf("self_src is null in the report: %v, %v", self, present)
	}
	if e := env.Tails["errors"]; e.Total != 1 || e.Items[0] != "vcalls * (lib/x86_64/libfoo.so) : machine x86_64 : AArch64 seulement" {
		t.Errorf("errors = %+v", e)
	}

	notes := strings.Join(env.Notes, "\n")
	if !strings.Contains(notes, "matches of lib/arm64-v8a/libfoo.so: Drakkar kept 2 of 3, in 2 functions (exact totals, functions whole); filters: slots=18,-8, max: 2") {
		t.Errorf("no note for the matches Drakkar cut: %q", env.Notes)
	}
	if !strings.Contains(notes, "no match in lib/arm64-v8a/libbar.so; filters: slots=18,-8, max: 2: a load is paired") {
		t.Errorf("no note for the ELF without match: %q", env.Notes)
	}
	if strings.Contains(notes, "no match in lib/arm64-v8a/libfoo.so") {
		t.Errorf("an ELF with matches was called empty: %q", env.Notes)
	}
}

func TestNativeVcallsTailsAreCutAtMaxRowsWithExactTotals(t *testing.T) {
	env := finishNativeVcallsFixture(t, vcallsReportBody, 1, NativeVcallsInput{Slots: []string{"18"}})
	for _, name := range []string{"functions", "matches"} {
		tail := env.Tails[name]
		if tail.Total != 2 || tail.Returned != 1 || !tail.Truncated {
			t.Errorf("%s tail = %+v; total counts the report's items", name, tail)
		}
	}
	head := env.Result.(map[string]any)["vcalls"].([]any)[0].(map[string]any)
	if head["matches_total"] != float64(3) || head["functions_total"] != float64(2) {
		t.Errorf("max_rows changed Drakkar's totals: %v", head)
	}
}

func TestNativeVcallsReportWithoutEntry(t *testing.T) {
	const body = `{"sha256": "abc", "elfs": [], "binding": [], "summary": {},
 "errors": ["vcalls * : aucun ELF AArch64"]}`
	env := finishNativeVcallsFixture(t, body, 50, NativeVcallsInput{Slots: []string{"18"}})
	if heads := env.Result.(map[string]any)["vcalls"].([]any); len(heads) != 0 {
		t.Errorf("head = %v", heads)
	}
	for _, name := range []string{"functions", "matches"} {
		if tail := env.Tails[name]; tail.Total != 0 || len(tail.Items) != 0 {
			t.Errorf("%s tail = %+v", name, tail)
		}
	}
	if e := env.Tails["errors"]; e.Total != 1 || e.Items[0] != "vcalls * : aucun ELF AArch64" {
		t.Errorf("errors = %+v", e)
	}
	if notes := strings.Join(env.Notes, "\n"); !strings.Contains(notes, "no vcalls entry") || strings.Contains(notes, "no match in") {
		t.Errorf("notes = %q", env.Notes)
	}
}

func vcallsCall(s *Service, apk, out string) (*Envelope, error) {
	return s.NativeVcalls(context.Background(), NativeVcallsInput{APK: apk, Slots: []string{"18"}, OutDir: out})
}

func TestNativeVcallsUnknownModeQuotesDrakkar(t *testing.T) {
	notes := refusedBy(t, "error: unexpected argument '--native-vcalls' found", 2, vcallsReportBody, vcallsCall)
	if !strings.Contains(notes, "does not know --native-vcalls: it predates the mode") {
		t.Errorf("notes = %q", notes)
	}
}

func TestNativeVcallsUnknownOptionQuotesDrakkar(t *testing.T) {
	notes := refusedBy(t, "error: unexpected argument '--native-vcalls-slot' found", 2, vcallsReportBody, vcallsCall)
	if !strings.Contains(notes, "does not know --native-vcalls-slot: it knows the --native-vcalls mode but not this option") {
		t.Errorf("notes = %q", notes)
	}
}
