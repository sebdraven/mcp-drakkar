package mcptools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/sebdraven/mcp-drakkar/internal/muninn"
	"github.com/sebdraven/mcp-drakkar/internal/service"
)

// The expected surface, written out rather than counted, so that adding or losing
// a tool is a deliberate edit here and not a silent change in behaviour.
var wantTools = []string{
	"drakkar_api_surface",
	"drakkar_assets",
	"drakkar_bundle",
	"drakkar_bundle_class",
	"drakkar_bundle_index",
	"drakkar_callgraph",
	"drakkar_cert",
	"drakkar_dart_snapshot",
	"drakkar_dating",
	"drakkar_decompile",
	"drakkar_dex_xrefs",
	"drakkar_diff_dex",
	"drakkar_diff_explain",
	"drakkar_diff_matrix",
	"drakkar_diff_strings",
	"drakkar_disasm",
	"drakkar_dyn_entrypoints",
	"drakkar_extract_entry",
	"drakkar_extract_libs",
	"drakkar_job_cancel",
	"drakkar_job_list",
	"drakkar_job_status",
	"drakkar_legend",
	"drakkar_list_entries",
	"drakkar_manifest",
	"drakkar_native",
	"drakkar_native_arch",
	"drakkar_native_async_graph",
	"drakkar_native_fields",
	"drakkar_native_find",
	"drakkar_native_labels",
	"drakkar_native_slice",
	"drakkar_native_strings",
	"drakkar_native_symex",
	"drakkar_native_vcalls",
	"drakkar_native_vtables",
	"drakkar_native_words",
	"drakkar_native_xrefs",
	"drakkar_orphan_audit",
	"drakkar_probe_api",
	"drakkar_reflection_inputs",
	"drakkar_resources",
	"drakkar_scan",
	"drakkar_strings",
	"drakkar_version",
	"trace_check",
	"trace_claim",
	"trace_export",
	"trace_export_annotations",
	"trace_retract",
	"trace_session_close",
	"trace_session_resume",
	"trace_session_start",
}

// connect registers the tools against a real server and lists them over an
// in-memory transport. It runs no drakkar: nothing here leaves the process.
func connect(t *testing.T) *mcp.ClientSession {
	t.Helper()
	return connectService(t, service.New(service.DefaultTimeouts()))
}

func connectService(t *testing.T, svc *service.Service) *mcp.ClientSession {
	t.Helper()
	ctx := context.Background()

	server := mcp.NewServer(&mcp.Implementation{
		Name:    "drakkar",
		Version: "test",
	}, &mcp.ServerOptions{
		Instructions: Instructions,
	})
	// AddTool panics when a schema cannot be inferred from an input or output
	// type, which would leave the server dead on arrival. Registering here is what
	// catches that before a release rather than on a client's first connection.
	Register(server, svc)

	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	serverSession, err := server.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = serverSession.Close() })

	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "test"}, nil)
	clientSession, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientSession.Close() })
	return clientSession
}

func listTools(t *testing.T, cs *mcp.ClientSession) map[string]*mcp.Tool {
	t.Helper()
	got := map[string]*mcp.Tool{}
	for tool, err := range cs.Tools(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		if _, dup := got[tool.Name]; dup {
			t.Errorf("tool %q is registered twice", tool.Name)
		}
		got[tool.Name] = tool
	}
	return got
}

func TestEveryToolIsRegisteredWithASchema(t *testing.T) {
	got := listTools(t, connect(t))

	for _, name := range wantTools {
		tool, ok := got[name]
		if !ok {
			t.Errorf("tool %q is missing", name)
			continue
		}
		if tool.InputSchema == nil {
			t.Errorf("tool %q has no input schema", name)
		}
		if len(tool.Description) < 80 {
			t.Errorf("tool %q has a description of %d characters; it is where the caveats live", name, len(tool.Description))
		}
	}
	if len(got) != len(wantTools) {
		for name := range got {
			if !contains(wantTools, name) {
				t.Errorf("unexpected tool %q", name)
			}
		}
		t.Errorf("registered %d tools, expected %d", len(got), len(wantTools))
	}
}

func TestToolNamesAreNamespaced(t *testing.T) {
	for name := range listTools(t, connect(t)) {
		if !strings.HasPrefix(name, "drakkar_") && !strings.HasPrefix(name, "trace_") {
			t.Errorf("tool %q is not namespaced", name)
		}
	}
}

// Without DRAKKAR_MUNINN_DB the trace_* tools are still listed, and each one
// answers how to turn Muninn on rather than failing obscurely.
func TestTraceToolsSayMuninnIsDisabled(t *testing.T) {
	cs := connect(t)
	calls := map[string]map[string]any{
		"trace_session_start":      {"title": "a sample"},
		"trace_session_resume":     {"session_id": "x"},
		"trace_session_close":      {},
		"trace_claim":              {"text": "x", "kind": "hypothesis"},
		"trace_retract":            {"claim_id": "x", "reason": "y"},
		"trace_export":             {},
		"trace_export_annotations": {},
		"trace_check":              {},
	}
	for name, args := range calls {
		res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !res.IsError || len(res.Content) == 0 {
			t.Errorf("%s: answered %+v, want an error", name, res)
			continue
		}
		text, ok := res.Content[0].(*mcp.TextContent)
		if !ok || !strings.Contains(text.Text, "DRAKKAR_MUNINN_DB") || !strings.Contains(text.Text, "disabled") {
			t.Errorf("%s: %+v does not say Muninn is disabled and how to enable it", name, res.Content[0])
		}
	}
}

func TestTraceExportsNameMcpDrakkarAsTheirExporter(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "muninn.db")
	store, err := muninn.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	svc := service.New(service.DefaultTimeouts())
	svc.UseMuninn(store)
	sess, _, err := store.StartSession(context.Background(), svc.MuninnOwner(), "test", "a sample")
	if err != nil {
		t.Fatal(err)
	}
	svc.SetCurrentSession(sess.ID)
	cs := connectService(t, svc)

	for tool, path := range map[string]string{
		"trace_export":             muninn.ExportPath(dbPath, sess.ID),
		"trace_export_annotations": muninn.AnnotationsPath(dbPath, sess.ID),
	} {
		res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: map[string]any{}})
		if err != nil || res.IsError {
			t.Fatalf("%s: err=%v result=%+v", tool, err, res)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Generator muninn.Generator `json:"generator"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		if doc.Generator.ExportedBy.Name != "mcp-drakkar" || doc.Generator.ServerVersions == nil {
			t.Errorf("%s: generator = %+v", tool, doc.Generator)
		}
	}
}

func TestInstructionsTellHowToUseMuninn(t *testing.T) {
	for _, want := range []string{"trace_session_start", "trace_claim", "observation_id", "DRAKKAR_MUNINN_DB", "trace_session_resume", "in parallel", "the session it was started in", "Call trace_check before trace_session_close", "trace_claim refuses a fact that derives from a hypothesis"} {
		if !strings.Contains(Instructions, want) {
			t.Errorf("the instructions do not mention %q", want)
		}
	}
}

func TestInstructionsStateTheEnvelopeAndThePathRules(t *testing.T) {
	// A caller that never reads stderr is the failure mode this server exists to
	// remove, so the contract has to be stated where every client sees it. And a
	// caller that passes a relative path has to be told before it does.
	for _, want := range []string{
		"stderr",
		"report_path",
		"tails",
		"truncated",
		"absolute",
		"out_dir",
		"never builds",
		"drakkar_version",
		"cancelled",
		"complete=false",
		"background",
		"drakkar_job_status",
		"envelope.json",
	} {
		if !strings.Contains(Instructions, want) {
			t.Errorf("the instructions do not mention %q", want)
		}
	}
}

// The tools that can run long are the ones a bridge cuts off, so each has to
// offer background and say so.
func TestLongToolsTakeBackground(t *testing.T) {
	got := listTools(t, connect(t))
	for _, name := range []string{
		"drakkar_manifest", "drakkar_cert", "drakkar_dating", "drakkar_strings",
		"drakkar_dyn_entrypoints", "drakkar_reflection_inputs", "drakkar_api_surface",
		"drakkar_orphan_audit", "drakkar_resources", "drakkar_assets", "drakkar_scan",
		"drakkar_diff_matrix", "drakkar_bundle", "drakkar_native",
		"drakkar_diff_dex", "drakkar_diff_explain", "drakkar_decompile",
		"drakkar_disasm", "drakkar_probe_api", "drakkar_dart_snapshot",
		"drakkar_native_strings", "drakkar_native_symex", "drakkar_native_xrefs",
		"drakkar_native_words", "drakkar_native_vtables", "drakkar_native_labels",
		"drakkar_native_find", "drakkar_native_slice", "drakkar_native_async_graph",
		"drakkar_native_fields", "drakkar_callgraph", "drakkar_native_vcalls",
		"drakkar_dex_xrefs",
	} {
		tool, ok := got[name]
		if !ok {
			t.Errorf("tool %q is missing", name)
			continue
		}
		if (strings.HasPrefix(name, "drakkar_native_") || name == "drakkar_callgraph" || name == "drakkar_dex_xrefs") && !strings.Contains(Instructions, name) {
			t.Errorf("the instructions do not list %q among the long tools", name)
		}
		schema, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(schema), `"background"`) {
			t.Errorf("tool %q has no background parameter", name)
		}
		if !strings.Contains(tool.Description, "drakkar_job_status") {
			t.Errorf("tool %q does not say how to follow a background call", name)
		}
	}
}

func contains(haystack []string, needle string) bool {
	for _, h := range haystack {
		if h == needle {
			return true
		}
	}
	return false
}

// A java anchor's dex fields are read in drakkar_callgraph, drakkar_disasm or
// drakkar_dex_xrefs, and each description has to say where.
func TestDescriptionsPointJavaAnchorsAtDexFields(t *testing.T) {
	got := listTools(t, connect(t))
	for name, wants := range map[string][]string{
		"drakkar_callgraph": {"dex_sha256", "shadowed_in", "descriptor_form", "shorty", "drakkar_disasm"},
		"drakkar_disasm":    {"; dex <name> <sha256>", "[<dex>]", "method field of a Muninn java anchor"},
		"drakkar_dex_xrefs": {"dex_sha256", "Muninn java anchor", "via_*", "drakkar_legend"},
		"trace_claim":       {"never guessed", "drakkar_callgraph", "; dex <name> <sha256>", "descriptor_form is full", "drakkar_dex_xrefs"},
	} {
		tool, ok := got[name]
		if !ok {
			t.Errorf("tool %q is missing", name)
			continue
		}
		for _, w := range wants {
			if !strings.Contains(tool.Description, w) {
				t.Errorf("%s: description does not say %q", name, w)
			}
		}
	}
}

// callTool decodes the structured answer of a successful call into out.
func callTool(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any, out any) *mcp.CallToolResult {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if out != nil && !res.IsError {
		raw, err := json.Marshal(res.StructuredContent)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatal(err)
		}
	}
	return res
}

func errorText(res *mcp.CallToolResult) string {
	if !res.IsError || len(res.Content) == 0 {
		return ""
	}
	text, _ := res.Content[0].(*mcp.TextContent)
	if text == nil {
		return ""
	}
	return text.Text
}

// Two connections, as two mcp-drakkar processes, on one database.
func TestTraceSessionsOfTwoConnectionsAreIsolated(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "muninn.db")
	connectOn := func() (*mcp.ClientSession, *muninn.Store) {
		store, err := muninn.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		svc := service.New(service.DefaultTimeouts())
		svc.UseMuninn(store)
		return connectService(t, svc), store
	}
	a, store := connectOn()
	b, _ := connectOn()

	var sa, sb SessionStartOutput
	callTool(t, a, "trace_session_start", map[string]any{"title": "a"}, &sa)
	callTool(t, b, "trace_session_start", map[string]any{"title": "b"}, &sb)
	if sa.SessionID == "" || sb.SessionID == "" || sb.ClosedPrevious != nil {
		t.Fatalf("starts: a=%+v b=%+v", sa, sb)
	}
	if !strings.HasPrefix(sa.OwnerLabel, "test/test pid ") {
		t.Errorf("owner_label = %q, want the client name, version and pid", sa.OwnerLabel)
	}
	if sess, err := store.Session(context.Background(), sa.SessionID); err != nil || sess.ClosedAt != "" {
		t.Errorf("B's start closed A's session: %+v, err %v", sess, err)
	}

	var ca ClaimOutput
	callTool(t, a, "trace_claim", map[string]any{"text": "a dropper", "kind": "hypothesis"}, &ca)
	if ca.SessionID != sa.SessionID {
		t.Errorf("A's claim went to %s, want %s", ca.SessionID, sa.SessionID)
	}
	res := callTool(t, b, "trace_claim", map[string]any{"text": "so it drops", "kind": "inference", "derives_from": []string{ca.ClaimID}}, nil)
	if !strings.Contains(errorText(res), "belongs to session "+sa.SessionID) {
		t.Errorf("B citing A's claim: %+v", res)
	}
	res = callTool(t, b, "trace_retract", map[string]any{"claim_id": ca.ClaimID, "reason": "not mine"}, nil)
	if !strings.Contains(errorText(res), "belongs to session "+sa.SessionID) {
		t.Errorf("B retracting A's claim: %+v", res)
	}

	var closed SessionView
	callTool(t, b, "trace_session_close", map[string]any{}, &closed)
	if closed.SessionID != sb.SessionID {
		t.Errorf("B closed %s, want %s", closed.SessionID, sb.SessionID)
	}
	if res := callTool(t, a, "trace_claim", map[string]any{"text": "still open", "kind": "hypothesis"}, nil); res.IsError {
		t.Errorf("B's close ended A's session: %s", errorText(res))
	}
	if res := callTool(t, b, "trace_claim", map[string]any{"text": "x", "kind": "hypothesis"}, nil); !strings.Contains(errorText(res), "no active session") {
		t.Errorf("B claimed with no session: %+v", res)
	}

	// Exporting another connection's session is a read, and allowed.
	var ex ExportOutput
	if res := callTool(t, b, "trace_export", map[string]any{"session_id": sa.SessionID}, &ex); res.IsError || ex.SessionID != sa.SessionID {
		t.Errorf("B exporting A's session: %s %+v", errorText(res), ex)
	}

	// B takes A's session over only with force.
	if res := callTool(t, b, "trace_session_resume", map[string]any{"session_id": sa.SessionID}, nil); !strings.Contains(errorText(res), "force") {
		t.Errorf("B resumed A's session without force: %+v", res)
	}
	var resumed SessionView
	callTool(t, b, "trace_session_resume", map[string]any{"session_id": sa.SessionID, "force": true}, &resumed)
	if resumed.SessionID != sa.SessionID {
		t.Fatalf("resumed = %+v", resumed)
	}
	if res := callTool(t, a, "trace_claim", map[string]any{"text": "x", "kind": "hypothesis"}, nil); !res.IsError {
		t.Error("A still writes to the session B took over")
	}
	if res := callTool(t, b, "trace_claim", map[string]any{"text": "x", "kind": "hypothesis"}, nil); res.IsError {
		t.Errorf("B cannot write to the session it took over: %s", errorText(res))
	}
}
