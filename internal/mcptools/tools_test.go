package mcptools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
<<<<<<< Updated upstream
	"github.com/sebdraven/mcp-drakkar/internal/ledger"
||||||| Stash base
=======
	"github.com/sebdraven/mcp-drakkar/internal/muninn"
>>>>>>> Stashed changes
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
	"drakkar_cert",
	"drakkar_dart_snapshot",
	"drakkar_dating",
	"drakkar_decompile",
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
	"trace_claim",
	"trace_export",
	"trace_export_annotations",
	"trace_retract",
	"trace_session_close",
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

<<<<<<< Updated upstream
// Without DRAKKAR_LEDGER_DB the trace_* tools are still listed, and each one
// answers how to turn the ledger on rather than failing obscurely.
func TestTraceToolsSayTheLedgerIsDisabled(t *testing.T) {
	cs := connect(t)
	calls := map[string]map[string]any{
		"trace_session_start":      {"title": "a sample"},
		"trace_session_close":      {},
		"trace_claim":              {"text": "x", "kind": "hypothesis"},
		"trace_retract":            {"claim_id": "x", "reason": "y"},
		"trace_export":             {},
		"trace_export_annotations": {},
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
		if !ok || !strings.Contains(text.Text, "DRAKKAR_LEDGER_DB") || !strings.Contains(text.Text, "disabled") {
			t.Errorf("%s: %+v does not say the ledger is disabled and how to enable it", name, res.Content[0])
		}
	}
}

func TestTraceExportsNameMcpDrakkarAsTheirExporter(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "ledger.db")
	store, err := ledger.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	sess, _, err := store.StartSession(context.Background(), "a sample")
	if err != nil {
		t.Fatal(err)
	}
	svc := service.New(service.DefaultTimeouts())
	svc.UseLedger(store)
	cs := connectService(t, svc)

	for tool, path := range map[string]string{
		"trace_export":             ledger.ExportPath(dbPath, sess.ID),
		"trace_export_annotations": ledger.AnnotationsPath(dbPath, sess.ID),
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
			Generator ledger.Generator `json:"generator"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		if doc.Generator.ExportedBy.Name != "mcp-drakkar" || doc.Generator.ServerVersions == nil {
			t.Errorf("%s: generator = %+v", tool, doc.Generator)
		}
	}
}

func TestInstructionsTellHowToUseTheLedger(t *testing.T) {
	for _, want := range []string{"trace_session_start", "trace_claim", "observation_id", "DRAKKAR_LEDGER_DB"} {
||||||| Stash base
=======
// Without DRAKKAR_MUNINN_DB the trace_* tools are still listed, and each one
// answers how to turn Muninn on rather than failing obscurely.
func TestTraceToolsSayMuninnIsDisabled(t *testing.T) {
	cs := connect(t)
	calls := map[string]map[string]any{
		"trace_session_start":      {"title": "a sample"},
		"trace_session_close":      {},
		"trace_claim":              {"text": "x", "kind": "hypothesis"},
		"trace_retract":            {"claim_id": "x", "reason": "y"},
		"trace_export":             {},
		"trace_export_annotations": {},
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
	sess, _, err := store.StartSession(context.Background(), "a sample")
	if err != nil {
		t.Fatal(err)
	}
	svc := service.New(service.DefaultTimeouts())
	svc.UseMuninn(store)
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
	for _, want := range []string{"trace_session_start", "trace_claim", "observation_id", "DRAKKAR_MUNINN_DB"} {
>>>>>>> Stashed changes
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
		"drakkar_native_fields",
	} {
		tool, ok := got[name]
		if !ok {
			t.Errorf("tool %q is missing", name)
			continue
		}
		if strings.HasPrefix(name, "drakkar_native_") && !strings.Contains(Instructions, name) {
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
