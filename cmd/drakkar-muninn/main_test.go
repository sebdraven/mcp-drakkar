package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/sebdraven/mcp-drakkar/internal/mcptools"
	"github.com/sebdraven/mcp-drakkar/internal/muninn"
	"github.com/sebdraven/mcp-drakkar/internal/muninn/check"
	"github.com/sebdraven/mcp-drakkar/internal/service"
	"github.com/sebdraven/mcp-drakkar/internal/version"
)

func TestOnlyLoopbackAddressesAreAccepted(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:8765", "[::1]:8765", "localhost:8765", "127.0.0.1:0"} {
		if err := checkLoopback(addr); err != nil {
			t.Errorf("%s refused: %v", addr, err)
		}
	}
	for _, addr := range []string{"0.0.0.0:8765", ":8765", "[::]:8765", "192.168.1.10:8765", "example.com:8765", "127.0.0.2:8765", "127.0.0.1", "localhost:"} {
		if err := checkLoopback(addr); err == nil {
			t.Errorf("%s accepted", addr)
		}
	}
}

func TestServeRefusesANonLoopbackAddressBeforeOpeningAnything(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"-addr", "0.0.0.0:8765", "-db", "/nonexistent/muninn.db"}, &stdout, &stderr)
	if code != 2 || !strings.Contains(stderr.String(), "not a loopback address") {
		t.Errorf("code=%d stderr=%q", code, stderr.String())
	}
}

func TestVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-version"}, &stdout, &stderr); code != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"drakkar-muninn " + version.Version + "\n", "commit:", "target:", "go:"} {
		if !strings.Contains(out, want) {
			t.Errorf("-version does not print %q:\n%s", want, out)
		}
	}
}

// seed writes a small Muninn database the way mcp-drakkar would, and returns its path:
// one observation of a raw ELF, and a claim anchored in it.
func seed(t *testing.T) (path, session, observation, claim string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "muninn.db")
	w, err := muninn.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ctx := context.Background()
	sess, _, err := w.StartSession(ctx, "seed-owner", "test/1 pid 1 2026-12-01T08:40:00Z", "a sample")
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	env := filepath.Join(out, muninn.EnvelopeFile)
	if err := os.WriteFile(env, []byte(`{"drakkar":{"complete":true},"notes":["n"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	lib := filepath.Join(t.TempDir(), "libx.so")
	if err := os.WriteFile(lib, []byte("\x7fELF a raw elf"), 0o644); err != nil {
		t.Fatal(err)
	}
	libSum, err := muninn.HashFile(lib)
	if err != nil {
		t.Fatal(err)
	}
	obs, err := w.RecordObservation(ctx, muninn.ObservationInput{Owner: "seed-owner", SessionID: sess.ID, Tool: "drakkar_native", Argv: []string{"drakkar", lib}, OutDir: out, EnvelopePath: env})
	if err != nil {
		t.Fatal(err)
	}
	c, err := w.AddClaim(ctx, "seed-owner", sess.ID, muninn.ClaimInput{
		Text:     "JNI_OnLoad registers three natives",
		Kind:     muninn.KindFact,
		Supports: []string{obs},
		Anchors: []muninn.AnchorInput{{
			Kind:          muninn.AnchorNative,
			ObservationID: obs,
			Origin:        muninn.OriginApp,
			ELF:           lib,
			ELFSHA256:     libSum,
			Arch:          "aarch64",
			Address:       "0x1a2b0",
		}},
		Triples: []muninn.TripleInput{{Subject: "JNI_OnLoad", Predicate: "registers", Object: "3 natives"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return path, sess.ID, obs, c.ID
}

func readOnlyHandler(t *testing.T, path string) http.Handler {
	t.Helper()
	store, err := muninn.OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return newHandler(store)
}

func get(t *testing.T, h http.Handler, method, target, host string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	req.Host = host
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var body map[string]any
	if strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
	}
	return rec, body
}

// exportedBy is generator.exported_by.name of a decoded export.
func exportedBy(body map[string]any) any {
	g, _ := body["generator"].(map[string]any)
	by, _ := g["exported_by"].(map[string]any)
	return by["name"]
}

func TestAPI(t *testing.T) {
	path, session, obs, claim := seed(t)
	h := readOnlyHandler(t, path)
	const host = "127.0.0.1:8765"

	rec, _ := get(t, h, "GET", "/api/sessions", host)
	var list []muninn.SessionSummary
	if err := json.Unmarshal(rec.Body.Bytes(), &list); rec.Code != 200 || err != nil || len(list) != 1 || list[0].ID != session || list[0].Counts.Claims != 1 || list[0].OwnerLabel != "test/1 pid 1 2026-12-01T08:40:00Z" {
		t.Errorf("/api/sessions: %d %s", rec.Code, rec.Body)
	}

	rec, _ = get(t, h, "GET", "/api/sessions/"+session+"/graph", host)
	var g muninn.Graph
	if err := json.Unmarshal(rec.Body.Bytes(), &g); rec.Code != 200 || err != nil {
		t.Fatalf("graph: %d %s", rec.Code, rec.Body)
	}
	if len(g.Edges) != 1 || g.Edges[0] != (muninn.Edge{From: claim, To: obs, Type: muninn.EdgeSupports}) || len(g.Anchors) != 1 || len(g.Triples) != 1 {
		t.Errorf("graph = %+v", g)
	}
	if len(g.Anchors) == 1 && strings.Join(g.Anchors[0].HashesVerified, ",") != "elf_sha256" {
		t.Errorf("graph anchor hashes_verified = %q", g.Anchors[0].HashesVerified)
	}

	rec, body := get(t, h, "GET", "/api/sessions/"+session+"/export", host)
	if rec.Code != 200 || body["format"] != muninn.ExportFormat || exportedBy(body) != "drakkar-muninn" {
		t.Errorf("export: %d %s", rec.Code, rec.Body)
	}
	rec, body = get(t, h, "GET", "/api/sessions/"+session+"/annotations", host)
	if rec.Code != 200 || body["format"] != muninn.AnnotationsFormat || body["image_base_assumed"] != "0x0" || exportedBy(body) != "drakkar-muninn" {
		t.Errorf("annotations: %d %s", rec.Code, rec.Body)
	}

	rec, body = get(t, h, "GET", "/api/observations/"+obs, host)
	if rec.Code != 200 || body["integrity"] != muninn.IntegrityOK || body["envelope"] == nil {
		t.Errorf("observation: %d %s", rec.Code, rec.Body)
	}

	for _, target := range []string{"/api/sessions/nope/graph", "/api/observations/nope", "/api/nothing"} {
		rec, body = get(t, h, "GET", target, host)
		if rec.Code != 404 || body["error"] == nil {
			t.Errorf("%s: %d %s", target, rec.Code, rec.Body)
		}
	}
}

// The route and trace_check answer the same for the same session.
func TestCheckRouteAnswersAsTraceCheck(t *testing.T) {
	path, session, _, _ := seed(t)
	ctx := context.Background()
	w, err := muninn.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	h, err := w.AddClaim(ctx, "seed-owner", session, muninn.ClaimInput{Text: "a dropper", Kind: muninn.KindHypothesis})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.AddClaim(ctx, "seed-owner", session, muninn.ClaimInput{Text: "it is a dropper", Kind: muninn.KindConclusion, DerivesFrom: []string{h.ID}}); err != nil {
		t.Fatal(err)
	}

	svc := service.New(service.DefaultTimeouts())
	svc.UseMuninn(w)
	server := mcp.NewServer(&mcp.Implementation{Name: "drakkar", Version: "test"}, nil)
	mcptools.Register(server, svc)
	st, ct := mcp.NewInMemoryTransports()
	ss, err := server.Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "test"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "trace_check", Arguments: map[string]any{"session": session}})
	if err != nil || res.IsError {
		t.Fatalf("trace_check: err=%v result=%+v", err, res)
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	var viaTool, viaHTTP check.Report
	if err := json.Unmarshal(raw, &viaTool); err != nil {
		t.Fatal(err)
	}

	h2 := readOnlyHandler(t, path)
	rec, _ := get(t, h2, "GET", "/api/sessions/"+session+"/check", "127.0.0.1:8765")
	if rec.Code != 200 {
		t.Fatalf("/check: %d %s", rec.Code, rec.Body)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &viaHTTP); err != nil {
		t.Fatal(err)
	}
	if viaHTTP.Total != 2 || !reflect.DeepEqual(viaTool, viaHTTP) {
		t.Errorf("/check answered\n%+v\ntrace_check answered\n%+v", viaHTTP, viaTool)
	}

	rec, body := get(t, h2, "GET", "/api/sessions/nope/check", "127.0.0.1:8765")
	if rec.Code != 404 || body["error"] == nil {
		t.Errorf("unknown session: %d %s", rec.Code, rec.Body)
	}
}

// The legend states each rule in the words of trace_check.
func TestLegendStatesEveryCheckRule(t *testing.T) {
	path, _, _, _ := seed(t)
	h := readOnlyHandler(t, path)
	rec, _ := get(t, h, "GET", "/", "127.0.0.1:8765")
	page := rec.Body.String()
	for _, r := range check.Rules {
		if !strings.Contains(page, `data-rule="`+r.ID+`"`) || !strings.Contains(page, "<dd>"+r.Summary+"</dd>") {
			t.Errorf("the legend does not state %s as %q", r.ID, r.Summary)
		}
	}
	for _, want := range []string{`id="tab-checks"`, `data-tab="checks"`, `id="run-check"`, `id="checks-ran"`, "A warning is not a fault in itself: an open hypothesis is legitimate"} {
		if !strings.Contains(page, want) {
			t.Errorf("index.html has no %s", want)
		}
	}
	rec, _ = get(t, h, "GET", "/app.js", "127.0.0.1:8765")
	if !strings.Contains(rec.Body.String(), "'/check'") {
		t.Error("app.js does not read /check")
	}
}

func TestAPIHasNoWriteRoute(t *testing.T) {
	path, session, _, _ := seed(t)
	h := readOnlyHandler(t, path)
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		for _, target := range []string{"/api/sessions", "/api/sessions/" + session + "/graph", "/api/sessions/" + session + "/check", "/"} {
			rec, body := get(t, h, method, target, "127.0.0.1:8765")
			if rec.Code != http.StatusMethodNotAllowed || body["error"] == nil {
				t.Errorf("%s %s: %d %s", method, target, rec.Code, rec.Body)
			}
		}
	}
}

func TestRequestsMustNameALoopbackHost(t *testing.T) {
	path, _, _, _ := seed(t)
	h := readOnlyHandler(t, path)
	rec, body := get(t, h, "GET", "/api/sessions", "attacker.example:8765")
	if rec.Code != http.StatusForbidden || body["error"] == nil {
		t.Errorf("foreign Host: %d %s", rec.Code, rec.Body)
	}
	for _, host := range []string{"localhost:8765", "[::1]:8765", "127.0.0.1:8765"} {
		if rec, _ := get(t, h, "GET", "/api/sessions", host); rec.Code != 200 {
			t.Errorf("Host %s: %d", host, rec.Code)
		}
	}
}

func TestUIIsServedWithoutExternalResource(t *testing.T) {
	path, _, _, _ := seed(t)
	h := readOnlyHandler(t, path)
	for _, target := range []string{"/", "/app.js", "/style.css"} {
		rec, _ := get(t, h, "GET", target, "127.0.0.1:8765")
		if rec.Code != 200 {
			t.Errorf("%s: %d", target, rec.Code)
			continue
		}
		for _, bad := range []string{"http://", "https://", "//cdn"} {
			if strings.Contains(strings.ReplaceAll(rec.Body.String(), "http://www.w3.org/2000/svg", ""), bad) {
				t.Errorf("%s references %q", target, bad)
			}
		}
		if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
			t.Errorf("%s: CSP = %q", target, csp)
		}
	}
}

// Live mode polls, but only with GET: no other method, no push channel.
func TestUIOnlyReads(t *testing.T) {
	path, _, _, _ := seed(t)
	h := readOnlyHandler(t, path)
	rec, _ := get(t, h, "GET", "/app.js", "127.0.0.1:8765")
	js := rec.Body.String()
	for _, bad := range []string{"POST", "PUT", "PATCH", "DELETE", "WebSocket", "EventSource", "sendBeacon", "innerHTML", "insertAdjacentHTML"} {
		if strings.Contains(js, bad) {
			t.Errorf("app.js uses %s", bad)
		}
	}
	if !strings.Contains(js, "'/api/sessions'") {
		t.Error("app.js does not poll /api/sessions")
	}
	rec, _ = get(t, h, "GET", "/", "127.0.0.1:8765")
	for _, want := range []string{`id="live"`, `id="refresh"`, `id="resizer"`, `id="fit"`} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("index.html has no %s", want)
		}
	}
}

func TestExportSubcommands(t *testing.T) {
	path, session, _, _ := seed(t)
	var stdout, stderr bytes.Buffer
	if code := run([]string{"export", "-db", path, "-session", session}, &stdout, &stderr); code != 0 {
		t.Fatalf("export: code=%d stderr=%s", code, stderr.String())
	}
	var ex muninn.Export
	if err := json.Unmarshal(stdout.Bytes(), &ex); err != nil || ex.Format != muninn.ExportFormat || ex.Session.ID != session {
		t.Errorf("export: %v %s", err, stdout.String())
	}
	if ex.Generator.ExportedBy.Name != "drakkar-muninn" || ex.Generator.ExportedBy.Version != version.Version {
		t.Errorf("export: exported_by = %+v", ex.Generator.ExportedBy)
	}

	out := filepath.Join(t.TempDir(), "annotations.json")
	stdout.Reset()
	if code := run([]string{"annotations", "-db", path, "-session", session, "-o", out}, &stdout, &stderr); code != 0 {
		t.Fatalf("annotations: code=%d stderr=%s", code, stderr.String())
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var an muninn.Annotations
	if err := json.Unmarshal(raw, &an); err != nil || an.Format != muninn.AnnotationsFormat || len(an.Annotations) != 1 {
		t.Errorf("annotations: %v %s", err, raw)
	}
	if an.Generator.ExportedBy.Name != "drakkar-muninn" {
		t.Errorf("annotations: exported_by = %+v", an.Generator.ExportedBy)
	}

	stdout.Reset()
	if code := run([]string{"sessions", "-db", path}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), session) {
		t.Errorf("sessions: code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	if code := run([]string{"export", "-db", path}, &stdout, &stderr); code != 2 {
		t.Errorf("export without -session: code=%d", code)
	}
	if code := run([]string{"sessions", "-db", "relative.db"}, &stdout, &stderr); code != 1 {
		t.Errorf("relative -db: code=%d", code)
	}
}

func TestSubcommandsNeverWrite(t *testing.T) {
	path, session, _, _ := seed(t)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	for _, args := range [][]string{{"sessions", "-db", path}, {"export", "-db", path, "-session", session}, {"annotations", "-db", path, "-session", session}} {
		if code := run(args, &stdout, &stderr); code != 0 {
			t.Fatalf("%v: code=%d stderr=%s", args, code, stderr.String())
		}
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("reading the Muninn database changed the file")
	}
}
