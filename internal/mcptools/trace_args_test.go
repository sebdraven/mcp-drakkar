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

func traceConnection(t *testing.T) (*service.Service, *muninn.Store, string, *mcp.ClientSession) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "muninn.db")
	store, err := muninn.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	svc := service.New(service.DefaultTimeouts())
	svc.UseMuninn(store)
	return svc, store, dbPath, connectService(t, svc)
}

func TestTraceSessionResumeTakesSessionOrSessionID(t *testing.T) {
	svc, store, _, cs := traceConnection(t)
	sess, _, err := store.StartSession(context.Background(), svc.MuninnOwner(), "test", "a sample")
	if err != nil {
		t.Fatal(err)
	}

	for name, args := range map[string]map[string]any{
		"session":    {"session": sess.ID},
		"session_id": {"session_id": sess.ID},
		"both equal": {"session": sess.ID, "session_id": sess.ID},
	} {
		svc.ClearCurrentSession(sess.ID)
		var got SessionView
		res := callTool(t, cs, "trace_session_resume", args, &got)
		if res.IsError || got.SessionID != sess.ID || svc.CurrentSession() != sess.ID {
			t.Errorf("%s: %s %+v, current session %q", name, errorText(res), got, svc.CurrentSession())
		}
	}

	svc.ClearCurrentSession(sess.ID)
	const other = "00000000-0000-4000-8000-000000000000"
	res := callTool(t, cs, "trace_session_resume", map[string]any{"session": sess.ID, "session_id": other}, nil)
	if msg := errorText(res); !strings.Contains(msg, sess.ID) || !strings.Contains(msg, other) {
		t.Errorf("both different: %+v", res)
	}
	res = callTool(t, cs, "trace_session_resume", map[string]any{}, nil)
	if msg := errorText(res); !strings.Contains(msg, "session is required: the id of the open session to resume") {
		t.Errorf("neither: %+v", res)
	}
	if cur := svc.CurrentSession(); cur != "" {
		t.Errorf("a refused resume set the current session to %q", cur)
	}
}

func TestTraceExportsTakeSessionOrSessionID(t *testing.T) {
	svc, store, dbPath, cs := traceConnection(t)
	ctx := context.Background()
	exported, _, err := store.StartSession(ctx, "another-process", "other", "exported")
	if err != nil {
		t.Fatal(err)
	}
	current, _, err := store.StartSession(ctx, svc.MuninnOwner(), "test", "current")
	if err != nil {
		t.Fatal(err)
	}
	svc.SetCurrentSession(current.ID)

	pathOf := map[string]func(string, string) string{
		"trace_export":             muninn.ExportPath,
		"trace_export_annotations": muninn.AnnotationsPath,
	}
	for tool, path := range pathOf {
		for name, tc := range map[string]struct {
			args map[string]any
			want string
		}{
			"session":    {map[string]any{"session": exported.ID}, exported.ID},
			"session_id": {map[string]any{"session_id": exported.ID}, exported.ID},
			"neither":    {map[string]any{}, current.ID},
		} {
			var got struct {
				Path      string `json:"path"`
				SessionID string `json:"session_id"`
			}
			res := callTool(t, cs, tool, tc.args, &got)
			if res.IsError || got.SessionID != tc.want || got.Path != path(dbPath, tc.want) {
				t.Errorf("%s, %s: %s %+v, want session %s", tool, name, errorText(res), got, tc.want)
				continue
			}
			if _, err := os.Stat(got.Path); err != nil {
				t.Errorf("%s, %s: %v", tool, name, err)
			}
		}

		res := callTool(t, cs, tool, map[string]any{"session": exported.ID, "session_id": current.ID}, nil)
		if msg := errorText(res); !strings.Contains(msg, exported.ID) || !strings.Contains(msg, current.ID) {
			t.Errorf("%s, both different: %+v", tool, res)
		}
	}
}

func TestSessionArgumentsAreNotRequired(t *testing.T) {
	tools := listTools(t, connect(t))
	for _, name := range []string{"trace_session_resume", "trace_export", "trace_export_annotations", "trace_check"} {
		tool, ok := tools[name]
		if !ok {
			t.Errorf("tool %q is missing", name)
			continue
		}
		raw, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatal(err)
		}
		var schema struct {
			Required   []string                   `json:"required"`
			Properties map[string]json.RawMessage `json:"properties"`
		}
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatal(err)
		}
		if len(schema.Required) != 0 {
			t.Errorf("%s requires %v", name, schema.Required)
		}
		for _, p := range []string{"session", "session_id"} {
			if _, ok := schema.Properties[p]; !ok {
				t.Errorf("%s has no %s property", name, p)
			}
		}
		if !strings.Contains(tool.Description, "session_id is still accepted") {
			t.Errorf("%s does not say session_id is still accepted", name)
		}
	}
}
