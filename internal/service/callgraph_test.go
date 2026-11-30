package service

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

const dexSHA256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// Shaped like drakkar --callgraph --format json: query given by name alone, so
// descriptor_matches is null; two overloads defined.
const callgraphReportBody = `{"mode": "callgraph",
 "input": {"path": "/a.apk", "sha256": "` + emptySHA256 + `"},
 "query": {"method": "Lcom/x/Y;->a", "depth": 2, "direction": "both", "max_nodes": 3},
 "target": {"found": true,
  "nodes": [{"signature": "Lcom/x/Y;->a(Ljava/lang/String;)V", "class": "Lcom/x/Y;", "name": "a", "descriptor": "(Ljava/lang/String;)V", "dex": "classes.dex", "dex_sha256": "` + dexSHA256 + `", "descriptor_form": "full"}],
  "descriptor_matches": null, "overloads_merged": true, "defined_descriptors": ["(I)V", "(Ljava/lang/String;)V"]},
 "roots": {"roots_mode": "manifest", "target_is_root": false, "target_root_stage": null, "reachable_from_roots": true,
  "paths": [["Lcom/x/Main;->onCreate(Landroid/os/Bundle;)V", "Lcom/x/Y;->a(Ljava/lang/String;)V"]]},
 "nodes": [
  {"signature": "Lcom/x/Main;->onCreate(Landroid/os/Bundle;)V", "class": "Lcom/x/Main;", "name": "onCreate", "descriptor": "(Landroid/os/Bundle;)V", "distance": -1, "side": "caller", "root_stage": "manifest", "external": false, "dex": "classes.dex", "dex_sha256": "` + dexSHA256 + `", "descriptor_form": "full"},
  {"signature": "Lcom/x/Y;->a(Ljava/lang/String;)V", "class": "Lcom/x/Y;", "name": "a", "descriptor": "(Ljava/lang/String;)V", "distance": 0, "side": "target", "root_stage": null, "external": false, "dex": "classes.dex", "dex_sha256": "` + dexSHA256 + `", "descriptor_form": "full"},
  {"signature": "Lcom/x/Z;->b()V", "class": "Lcom/x/Z;", "name": "b", "descriptor": "()V", "distance": 1, "side": "callee", "root_stage": null, "external": false, "dex": "classes.dex", "dex_sha256": "` + dexSHA256 + `", "descriptor_form": "full"}],
 "edges": [{"from": "Lcom/x/Main;->onCreate(Landroid/os/Bundle;)V", "to": "Lcom/x/Y;->a(Ljava/lang/String;)V", "callsite_offset": 18},
           {"from": "Lcom/x/Y;->a(Ljava/lang/String;)V", "to": "Lcom/x/Z;->b()V", "callsite_offset": 4}],
 "counts": {"nodes": 3, "edges": 2, "by_distance": {"-1": 1, "0": 1, "1": 1}},
 "truncated": true, "frontier_remaining": 7}`

// callgraphReport builds a report shaped like Drakkar's for the query
// Lcom/x/Y;->a(I)V, its slice reduced to the target. descriptorMatches is nil
// for null.
func callgraphReport(t *testing.T, found bool, descriptorMatches any, defined ...string) string {
	t.Helper()
	targetNodes, nodes := []any{}, []any{}
	byDistance := map[string]any{}
	if found {
		desc := "(I)V"
		if descriptorMatches == false {
			desc = "(J)V"
		}
		m := map[string]any{"signature": "Lcom/x/Y;->a" + desc, "class": "Lcom/x/Y;", "name": "a", "descriptor": desc,
			"dex": "classes.dex", "dex_sha256": dexSHA256, "descriptor_form": "full"}
		n := map[string]any{"distance": 0, "side": "target", "root_stage": nil, "external": false}
		for k, v := range m {
			n[k] = v
		}
		targetNodes = append(targetNodes, m)
		nodes = append(nodes, n)
		byDistance["0"] = 1
	}
	if defined == nil {
		defined = []string{}
	}
	raw, err := json.Marshal(map[string]any{
		"mode":  "callgraph",
		"input": map[string]any{"path": "/a.apk", "sha256": emptySHA256},
		"query": map[string]any{"method": "Lcom/x/Y;->a(I)V", "depth": 2, "direction": "both", "max_nodes": 500},
		"target": map[string]any{
			"found":               found,
			"nodes":               targetNodes,
			"descriptor_matches":  descriptorMatches,
			"overloads_merged":    true,
			"defined_descriptors": defined,
		},
		"roots": map[string]any{
			"roots_mode":           "manifest",
			"target_is_root":       false,
			"target_root_stage":    nil,
			"reachable_from_roots": false,
			"paths":                []any{},
		},
		"nodes":              nodes,
		"edges":              []any{},
		"counts":             map[string]any{"nodes": len(nodes), "edges": 0, "by_distance": byDistance},
		"truncated":          false,
		"frontier_remaining": 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func callgraphNotes(t *testing.T, body string) string {
	t.Helper()
	s, _ := testService(t)
	env := &Envelope{}
	if err := s.finishJSON(env, writeReport(t, body), "", callgraphInline, DefaultMaxRows); err != nil {
		t.Fatal(err)
	}
	noteCallgraph(env)
	return strings.Join(env.Notes, "\n")
}

const (
	overloadsNote  = "overloads of this name are one node"
	mismatchNote   = "descriptor_matches is false"
	notFoundNote   = "target.found is false"
	edgelessNote   = "defined in the DEX but has no edge at all"
	undefinedNote  = "target.defined_descriptors is empty"
	truncationNote = "frontier_remaining = "
)

func TestCallgraphArgv(t *testing.T) {
	two, hundred := 2, 100
	base := CallgraphInput{Class: "Lcom/x/Y;", Method: "a(Ljava/lang/String;)V"}
	for name, c := range map[string]struct {
		in   CallgraphInput
		want []string
	}{
		"no option": {
			base,
			[]string{"/a.apk", "--callgraph=Lcom/x/Y;->a(Ljava/lang/String;)V"},
		},
		"name alone": {
			CallgraphInput{Class: "Lcom/x/Y;", Method: "a"},
			[]string{"/a.apk", "--callgraph=Lcom/x/Y;->a"},
		},
		"depth": {
			CallgraphInput{Class: base.Class, Method: base.Method, Depth: &two},
			[]string{"/a.apk", "--callgraph=Lcom/x/Y;->a(Ljava/lang/String;)V", "--callgraph-depth=2"},
		},
		"direction": {
			CallgraphInput{Class: base.Class, Method: base.Method, Direction: "callers"},
			[]string{"/a.apk", "--callgraph=Lcom/x/Y;->a(Ljava/lang/String;)V", "--callgraph-direction=callers"},
		},
		"max nodes": {
			CallgraphInput{Class: base.Class, Method: base.Method, MaxNodes: &hundred},
			[]string{"/a.apk", "--callgraph=Lcom/x/Y;->a(Ljava/lang/String;)V", "--callgraph-max-nodes=100"},
		},
		"every option": {
			CallgraphInput{Class: base.Class, Method: base.Method, Depth: &two, Direction: "both", MaxNodes: &hundred},
			[]string{"/a.apk", "--callgraph=Lcom/x/Y;->a(Ljava/lang/String;)V", "--callgraph-depth=2", "--callgraph-direction=both", "--callgraph-max-nodes=100"},
		},
	} {
		argv, err := callgraphArgs("/a.apk", "/out/report.json", c.in).Argv()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := append(c.want, "--format=json", "--json-out=/out/report.json")
		if strings.Join(argv, "\x00") != strings.Join(want, "\x00") {
			t.Errorf("%s: argv = %q, want %q", name, argv, want)
		}
	}
}

func TestCallgraphRefusesBadFormsBeforeDrakkarRuns(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	stubDrakkar(t, "touch '"+marker+"'\nexit 1\n")
	s, base := testService(t)
	apk := filepath.Join(base, "a.apk")
	negative, zero, one := -1, 0, 1

	for name, in := range map[string]CallgraphInput{
		"no class":             {Path: apk, Method: "a"},
		"dotted class":         {Path: apk, Class: "com.x.Y", Method: "a"},
		"class without L":      {Path: apk, Class: "com/x/Y;", Method: "a"},
		"class without ;":      {Path: apk, Class: "Lcom/x/Y", Method: "a"},
		"class with space":     {Path: apk, Class: "Lcom/x /Y;", Method: "a"},
		"array class":          {Path: apk, Class: "[Lcom/x/Y;", Method: "a"},
		"no method":            {Path: apk, Class: "Lcom/x/Y;"},
		"method with space":    {Path: apk, Class: "Lcom/x/Y;", Method: "a (I)V"},
		"method with tab":      {Path: apk, Class: "Lcom/x/Y;", Method: "a\t(I)V"},
		"method with arrow":    {Path: apk, Class: "Lcom/x/Y;", Method: "Lcom/x/Y;->a(I)V"},
		"negative depth":       {Path: apk, Class: "Lcom/x/Y;", Method: "a", Depth: &negative},
		"negative max_nodes":   {Path: apk, Class: "Lcom/x/Y;", Method: "a", MaxNodes: &negative},
		"zero max_nodes":       {Path: apk, Class: "Lcom/x/Y;", Method: "a", MaxNodes: &zero},
		"no path":              {Class: "Lcom/x/Y;", Method: "a"},
		"relative path":        {Path: "a.apk", Class: "Lcom/x/Y;", Method: "a(Ljava/lang/String;)V"},
		"relative dotted path": {Path: "./a.dex", Class: "Lcom/x/Y;", Method: "a(Ljava/lang/String;)V"},
	} {
		if _, err := s.Callgraph(context.Background(), in); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("drakkar ran although every call should have been refused first")
	}

	for name, in := range map[string]CallgraphInput{
		"name and descriptor": {Class: "Lcom/x/Y;", Method: "a(Ljava/lang/String;)V"},
		"name alone":          {Class: "Lcom/x/Y;", Method: "a"},
		"constructor":         {Class: "Lcom/x/Y$1;", Method: "<init>()V"},
		"default package":     {Class: "LY;", Method: "b"},
		"depth 0":             {Class: "Lcom/x/Y;", Method: "a", Depth: &zero},
		"max_nodes 1":         {Class: "Lcom/x/Y;", Method: "a", MaxNodes: &one},
	} {
		if err := checkCallgraph(in); err != nil {
			t.Errorf("%s was refused: %v", name, err)
		}
	}
}

func TestCallgraphSplitsHeadAndTails(t *testing.T) {
	s, _ := testService(t)
	env := &Envelope{}
	if err := s.finishJSON(env, writeReport(t, callgraphReportBody), "", callgraphInline, 1); err != nil {
		t.Fatal(err)
	}
	noteCallgraph(env)

	head := env.Result.(map[string]any)
	for _, k := range []string{"mode", "input", "query", "target", "roots", "counts", "truncated", "frontier_remaining"} {
		if _, ok := head[k]; !ok {
			t.Errorf("head has no %s: %v", k, head)
		}
	}
	if _, ok := head["roots"].(map[string]any)["paths"]; ok {
		t.Error("roots.paths stayed in the head")
	}
	target := head["target"].(map[string]any)
	if n, _ := target["nodes"].([]any); len(n) != 1 {
		t.Errorf("target.nodes left the head: %v", target)
	}
	if d, _ := target["defined_descriptors"].([]any); len(d) != 2 {
		t.Errorf("target.defined_descriptors left the head: %v", target)
	}
	for _, k := range []string{"target.nodes", "target.defined_descriptors"} {
		if _, ok := env.Tails[k]; ok {
			t.Errorf("%s became a tail", k)
		}
	}
	for _, k := range []string{"nodes", "edges"} {
		if _, ok := head[k]; ok {
			t.Errorf("%s stayed in the head", k)
		}
	}
	if n := env.Tails["nodes"]; n.Total != 3 || n.Returned != 1 || !n.Truncated {
		t.Errorf("nodes tail = %+v", n)
	}
	if e := env.Tails["edges"]; e.Total != 2 || e.Returned != 1 || !e.Truncated {
		t.Errorf("edges tail = %+v", e)
	}
	if p := env.Tails["roots.paths"]; p.Total != 1 || p.Truncated {
		t.Errorf("roots.paths tail = %+v", p)
	}

	notes := strings.Join(env.Notes, "\n")
	if !strings.Contains(notes, truncationNote+"7") {
		t.Errorf("no note for the truncated slice: %q", env.Notes)
	}
	if !strings.Contains(notes, "2 "+overloadsNote+" ((I)V, (Ljava/lang/String;)V)") {
		t.Errorf("no note for the merged overloads: %q", env.Notes)
	}
	if strings.Contains(notes, notFoundNote) || strings.Contains(notes, mismatchNote) {
		t.Errorf("a note for a condition the report does not show: %q", env.Notes)
	}
}

func TestCallgraphOverloadsNoteNeedsTwoDefinitions(t *testing.T) {
	for name, c := range map[string]struct {
		defined []string
		want    int
	}{
		"none":  {nil, 0},
		"one":   {[]string{"(I)V"}, 0},
		"two":   {[]string{"(I)V", "(Ljava/lang/String;)V"}, 1},
		"three": {[]string{"(I)V", "(J)V", "(Ljava/lang/String;)V"}, 1},
	} {
		notes := callgraphNotes(t, callgraphReport(t, true, true, c.defined...))
		if got := strings.Count(notes, overloadsNote); got != c.want {
			t.Errorf("%s: %d overloads notes, want %d: %q", name, got, c.want, notes)
		}
		if strings.Contains(notes, "overloads_merged is true") {
			t.Errorf("%s: a note on overloads_merged alone: %q", name, notes)
		}
	}
}

func TestCallgraphNotesDescriptorMismatch(t *testing.T) {
	notes := callgraphNotes(t, callgraphReport(t, true, false, "(I)V"))
	if !strings.Contains(notes, mismatchNote) || !strings.Contains(notes, "does NOT mean the overload is absent") {
		t.Errorf("notes = %q", notes)
	}
	if strings.Contains(notes, notFoundNote) || strings.Contains(notes, overloadsNote) {
		t.Errorf("notes = %q", notes)
	}

	for name, matches := range map[string]any{"true": true, "null": nil} {
		if notes := callgraphNotes(t, callgraphReport(t, true, matches, "(I)V")); strings.Contains(notes, mismatchNote) {
			t.Errorf("descriptor_matches %s: notes = %q", name, notes)
		}
	}
}

func TestCallgraphNotesTargetNotFound(t *testing.T) {
	notes := callgraphNotes(t, callgraphReport(t, false, nil))
	if !strings.Contains(notes, notFoundNote) || !strings.Contains(notes, undefinedNote) {
		t.Errorf("without defined_descriptors: notes = %q", notes)
	}
	if strings.Contains(notes, edgelessNote) {
		t.Errorf("without defined_descriptors: notes = %q", notes)
	}

	notes = callgraphNotes(t, callgraphReport(t, false, nil, "(I)V"))
	if !strings.Contains(notes, notFoundNote) || !strings.Contains(notes, "((I)V), so the method is "+edgelessNote) {
		t.Errorf("with defined_descriptors: notes = %q", notes)
	}
	if strings.Contains(notes, undefinedNote) {
		t.Errorf("with defined_descriptors: notes = %q", notes)
	}

	for _, n := range []string{mismatchNote, overloadsNote, truncationNote} {
		if strings.Contains(notes, n) {
			t.Errorf("found=false: unexpected note %q in %q", n, notes)
		}
	}
}

func TestCallgraphRefusesZeroMaxNodes(t *testing.T) {
	zero := 0
	err := checkCallgraph(CallgraphInput{Class: "Lcom/x/Y;", Method: "a", MaxNodes: &zero})
	if err == nil || !strings.Contains(err.Error(), "Drakkar refuses 0") {
		t.Errorf("max_nodes=0: err = %v", err)
	}
}

// A drakkar without the mode refuses it; a report left by an earlier run must not be read.
func TestCallgraphUnknownModeQuotesDrakkar(t *testing.T) {
	const clap = "error: unexpected argument '--callgraph' found"
	stubDrakkar(t, `echo "`+clap+`" >&2
exit 2
`)
	s, base := testService(t)
	apk := filepath.Join(base, "a.apk")
	if err := os.WriteFile(apk, []byte("not really an apk"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(base, "out")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(out, "report.json")
	if err := os.WriteFile(stale, []byte(callgraphReportBody), 0o644); err != nil {
		t.Fatal(err)
	}

	env, err := s.Callgraph(context.Background(), CallgraphInput{Path: apk, Class: "Lcom/x/Y;", Method: "a", OutDir: out})
	if err != nil {
		t.Fatal(err)
	}
	if env.Result != nil {
		t.Errorf("a stale report was read: result = %v", env.Result)
	}
	notes := strings.Join(env.Notes, "\n")
	if !strings.Contains(notes, "does not know --callgraph") || !strings.Contains(notes, "Drakkar's message, verbatim: "+clap) {
		t.Errorf("notes = %q", env.Notes)
	}
	if _, err := os.Stat(stale); err == nil {
		t.Error("the stale report is still there")
	}
}

func TestLegendCallgraph(t *testing.T) {
	stubDrakkar(t, "echo 'CALLGRAPH LEGEND'\n")
	s, _ := testService(t)
	env, err := s.Legend(context.Background(), LegendInput{Topic: "callgraph"})
	if err != nil {
		t.Fatal(err)
	}
	argv := env.Drakkar.Argv[1:]
	if strings.Join(argv, " ") != "--legend --callgraph="+legendPlaceholder {
		t.Errorf("argv = %q", argv)
	}
	if text := env.Result.(map[string]any)["text"]; !strings.Contains(text.(string), "CALLGRAPH LEGEND") {
		t.Errorf("text = %v", text)
	}
}

const (
	shortyNote    = "descriptor_form shorty"
	predatesNote  = "this drakkar predates them"
	shadowedNote  = "(shadowed_in)"
	shortyTailFmt = " defined nodes returned have descriptor_form shorty"
)

// shadow is one element of shadowed_in.
func shadow(dex string) map[string]any {
	return map[string]any{"dex": dex, "dex_sha256": emptySHA256}
}

// withTargetNode rewrites target.nodes[0] and the matching nodes[0] of a
// callgraphReport body.
func withTargetNode(t *testing.T, body string, edit func(map[string]any)) string {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatal(err)
	}
	edit(doc["target"].(map[string]any)["nodes"].([]any)[0].(map[string]any))
	edit(doc["nodes"].([]any)[0].(map[string]any))
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestCallgraphKeepsDexFieldsOfNodes(t *testing.T) {
	body := withTargetNode(t, callgraphReport(t, true, true, "(I)V"), func(n map[string]any) {
		n["shadowed_in"] = []any{shadow("classes3.dex")}
	})
	s, _ := testService(t)
	env := &Envelope{}
	if err := s.finishJSON(env, writeReport(t, body), "", callgraphInline, DefaultMaxRows); err != nil {
		t.Fatal(err)
	}
	target := env.Result.(map[string]any)["target"].(map[string]any)
	for name, n := range map[string]map[string]any{
		"target.nodes": target["nodes"].([]any)[0].(map[string]any),
		"nodes":        env.Tails["nodes"].Items[0].(map[string]any),
	} {
		if n["dex"] != "classes.dex" || n["dex_sha256"] != dexSHA256 || n["descriptor_form"] != "full" {
			t.Errorf("%s lost a dex field: %v", name, n)
		}
		if sh, _ := n["shadowed_in"].([]any); len(sh) != 1 || sh[0].(map[string]any)["dex"] != "classes3.dex" {
			t.Errorf("%s lost shadowed_in: %v", name, n)
		}
	}
}

func TestCallgraphNotesAnchorFields(t *testing.T) {
	base := callgraphReport(t, true, true, "(I)V")
	for name, c := range map[string]struct {
		edit       func(map[string]any)
		want, nope []string
	}{
		"full": {
			func(map[string]any) {},
			nil, []string{shortyNote, predatesNote, shadowedNote, shortyTailFmt},
		},
		"shorty": {
			func(n map[string]any) { n["descriptor_form"] = "shorty"; n["descriptor"] = "VI" },
			[]string{"target node Lcom/x/Y;->a(I)V has " + shortyNote, "1 of the 1" + shortyTailFmt}, []string{predatesNote},
		},
		"older drakkar": {
			func(n map[string]any) { delete(n, "descriptor_form"); delete(n, "dex"); delete(n, "dex_sha256") },
			[]string{predatesNote, "`; dex` lines of drakkar_disasm"}, []string{shortyNote, shadowedNote},
		},
		"shadowed": {
			func(n map[string]any) { n["shadowed_in"] = []any{shadow("classes2.dex"), shadow("classes3.dex")} },
			[]string{"class Lcom/x/Y; is also defined in classes2.dex, classes3.dex " + shadowedNote + ": the node was read from classes.dex"}, []string{shortyNote, predatesNote},
		},
		"empty shadowed_in": {
			func(n map[string]any) { n["shadowed_in"] = []any{} },
			nil, []string{shadowedNote},
		},
	} {
		notes := callgraphNotes(t, withTargetNode(t, base, c.edit))
		for _, w := range c.want {
			if !strings.Contains(notes, w) {
				t.Errorf("%s: no %q in %q", name, w, notes)
			}
		}
		for _, n := range c.nope {
			if strings.Contains(notes, n) {
				t.Errorf("%s: unexpected %q in %q", name, n, notes)
			}
		}
	}
}

// withNodes appends nodes to the nodes tail of a callgraphReport body.
func withNodes(t *testing.T, body string, extra ...map[string]any) string {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatal(err)
	}
	nodes := doc["nodes"].([]any)
	for _, n := range extra {
		nodes = append(nodes, n)
	}
	doc["nodes"] = nodes
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestCallgraphShortyNoteCountsDefinedNodesOnly(t *testing.T) {
	external := func(sig string) map[string]any {
		return map[string]any{"signature": sig, "class": "Ljava/lang/String;", "name": "length", "descriptor": "I",
			"distance": 1, "side": "callee", "root_stage": nil, "external": true, "descriptor_form": "shorty"}
	}
	base := callgraphReport(t, true, true, "(I)V")

	notes := callgraphNotes(t, withNodes(t, base, external("Ljava/lang/String;->length"), external("Ljava/lang/Object;->hashCode")))
	if strings.Contains(notes, shortyTailFmt) || strings.Contains(notes, shortyNote) {
		t.Errorf("external shorty nodes alone gave a note: %q", notes)
	}

	defined := map[string]any{"signature": "Lcom/x/Z;->b", "class": "Lcom/x/Z;", "name": "b", "descriptor": "VL",
		"distance": 1, "side": "callee", "root_stage": nil, "external": false,
		"dex": "classes.dex", "dex_sha256": dexSHA256, "descriptor_form": "shorty"}
	notes = callgraphNotes(t, withNodes(t, base, external("Ljava/lang/String;->length"), defined))
	if !strings.Contains(notes, "1 of the 2"+shortyTailFmt) {
		t.Errorf("one defined shorty node among two defined: notes = %q", notes)
	}
}

func TestCallgraphShadowedNoteNamesDexEntries(t *testing.T) {
	notes := callgraphNotes(t, withTargetNode(t, callgraphReport(t, true, true, "(I)V"), func(n map[string]any) {
		n["shadowed_in"] = []any{shadow("classes2.dex")}
	}))
	if !strings.Contains(notes, "also defined in classes2.dex "+shadowedNote) {
		t.Errorf("shadowed_in note does not name classes2.dex: %q", notes)
	}
	if strings.Contains(notes, "map[") {
		t.Errorf("shadowed_in note prints a map: %q", notes)
	}
}
