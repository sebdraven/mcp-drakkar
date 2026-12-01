package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"unicode"

	"github.com/sebdraven/mcp-drakkar/internal/drakkar"
)

// DexXrefsInput drives --dex-xrefs. The class and method of a ref are those of
// a Muninn java anchor.
type DexXrefsInput struct {
	Path string `json:"path" jsonschema:"absolute path to one APK or raw DEX, recognised by content rather than by extension"`

	Methods []string `json:"methods,omitempty" jsonschema:"method targets Lcom/x/Y;->name, or Lcom/x/Y;->name(desc)ret with the DEX descriptor, one --dex-xrefs-method each, always passed attached with ="`
	Strings []string `json:"strings,omitempty" jsonschema:"substrings of string constants, one --dex-xrefs-string each, always passed attached with =, so one starting with - is never read as an option"`

	Hierarchy bool `json:"hierarchy,omitempty" jsonschema:"also match the calls dispatched to a method target through its class hierarchy, virtual and interface dispatch included (--dex-xrefs-hierarchy)"`
	Max       *int `json:"max,omitempty" jsonschema:"refs Drakkar renders per target (--dex-xrefs-max); refs_total stays exact; omitted, Drakkar's default"`

	OutDir string `json:"out_dir,omitempty" jsonschema:"absolute directory for this call's output; omitted, a fresh directory under the system temp directory is used and its path comes back in report_path"`

	Background bool `json:"background,omitempty" jsonschema:"run as a job detached from this request and answer at once with a job_id; out_dir is then required, and drakkar_job_status gives the outcome"`

	MaxRows        *int `json:"max_rows,omitempty" jsonschema:"how many refs to return inline, every target together; the whole report stays in report_path"`
	TimeoutSeconds *int `json:"timeout_seconds,omitempty" jsonschema:"override the timeout for this call"`
}

// DexXrefs runs --dex-xrefs.
func (s *Service) DexXrefs(ctx context.Context, in DexXrefsInput) (*Envelope, error) {
	if err := checkDexXrefs(in); err != nil {
		return nil, err
	}
	input, err := s.resolveOne("path", in.Path)
	if err != nil {
		return nil, err
	}
	out, err := s.begin("dex_xrefs", in.OutDir)
	if err != nil {
		return nil, err
	}
	reportPath, err := out.file("report.json")
	if err != nil {
		return nil, err
	}
	// A refused run writes no report: an earlier one must not pass for it.
	if err := os.Remove(reportPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("removing the earlier report at %s: %w", reportPath, err)
	}
	// Same class as drakkar_callgraph: both decode every method.
	timeout := s.timeout(s.timeouts.Diff, in.TimeoutSeconds)
	env, _, err := s.invoke(ctx, out, timeout, dexXrefsArgs(input, reportPath, in))
	if err != nil {
		return nil, err
	}
	if err := s.finishDexXrefs(env, reportPath, ClampRows(in.MaxRows), in); err != nil {
		return nil, err
	}
	return env, nil
}

// checkDexXrefs checks the form only; Drakkar refuses the rest.
func checkDexXrefs(in DexXrefsInput) error {
	if len(in.Methods) == 0 && len(in.Strings) == 0 {
		return errors.New("give at least one target: a method in methods, such as Lcom/x/Y;->a, or a substring in strings")
	}
	for i, m := range in.Methods {
		class, name, ok := strings.Cut(m, "->")
		if !ok || !callgraphClassRe.MatchString(class) || name == "" {
			return fmt.Errorf("methods[%d] %q is not a method target such as Lcom/x/Y;->a or Lcom/x/Y;->a(I)V", i, m)
		}
		if strings.ContainsFunc(m, unicode.IsSpace) {
			return fmt.Errorf("methods[%d] %q contains a space", i, m)
		}
	}
	for i, v := range in.Strings {
		if v == "" {
			return fmt.Errorf("strings[%d] is empty", i)
		}
	}
	return checkNotNegative("max", in.Max)
}

// dexXrefsArgs passes one option per target, each attached with '='.
func dexXrefsArgs(input, reportPath string, in DexXrefsInput) *drakkar.Args {
	return drakkar.New().Positional(input).Switch("--dex-xrefs").
		Multi("--dex-xrefs-method", in.Methods).
		Multi("--dex-xrefs-string", in.Strings).
		SwitchIf("--dex-xrefs-hierarchy", in.Hierarchy).
		Int("--dex-xrefs-max", in.Max).
		JSONReport(reportPath)
}

type dexXrefsReport struct {
	Input            any              `json:"input"`
	Dexes            []any            `json:"dexes"`
	ClassesSkipped   any              `json:"classes_skipped"`
	MethodsUndecoded any              `json:"methods_undecoded"`
	Targets          []map[string]any `json:"targets"`
	Errors           []any            `json:"errors"`
}

// finishDexXrefs puts the input, the DEX read and each target without its refs
// in the head, and the refs of every target, whole, in one tail cut at maxRows.
func (s *Service) finishDexXrefs(env *Envelope, path string, maxRows int, in DexXrefsInput) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		if env.Drakkar.ExitCode != 0 || env.Drakkar.TimedOut {
			noteNativeModeRefusal(env, "--dex-xrefs")
			return nil
		}
		return fmt.Errorf("reading the report Drakkar was asked to write at %s: %w", path, err)
	}
	var r dexXrefsReport
	if err := json.Unmarshal(raw, &r); err != nil {
		return fmt.Errorf("parsing %s: %w", path, err)
	}

	targets := make([]any, 0, len(r.Targets))
	var refs []any
	var notes []string
	for _, t := range r.Targets {
		targets = append(targets, headWithout(t, "refs"))
		items, _ := t["refs"].([]any)
		for _, it := range items {
			refs = append(refs, nativeRow(t, it, "target"))
		}
		where := fmt.Sprintf("%v target %v", t["kind"], t["target"])
		if t["truncated"] == true {
			notes = append(notes, fmt.Sprintf("refs of %s: Drakkar kept %d of %v (exact total); max raises Drakkar's cap per target", where, len(items), t["refs_total"]))
		}
		if t["refs_total"] == float64(0) {
			notes = append(notes, fmt.Sprintf("no ref to %s%s: reflection, invoke-custom and calls from native code escape the mode, so no ref is not proof that it is unused", where, hierarchyHint(t, in)))
		}
	}
	errs := nonNil(r.Errors)

	env.Result = map[string]any{
		"input":             r.Input,
		"dexes":             nonNil(r.Dexes),
		"classes_skipped":   r.ClassesSkipped,
		"methods_undecoded": r.MethodsUndecoded,
		"targets":           targets,
	}
	env.Tails = map[string]Tail{
		"refs":   makeTail(nonNil(refs), maxRows),
		"errors": makeTail(errs, len(errs)),
	}
	env.ReportPath = path

	if len(r.Targets) == 0 {
		env.note("the report holds no target: errors says why")
	}
	for _, n := range notes {
		env.note(n)
	}
	if len(errs) > 0 {
		env.note(fmt.Sprintf("%d error(s) in the report", len(errs)))
	}
	return nil
}

// hierarchyHint recalls hierarchy for a method target searched without it.
func hierarchyHint(t map[string]any, in DexXrefsInput) string {
	if t["kind"] != "method" || in.Hierarchy {
		return ""
	}
	return " (hierarchy was not set: a call dispatched through a subclass or an interface is not matched)"
}
