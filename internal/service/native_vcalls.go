package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"

	"github.com/sebdraven/mcp-drakkar/internal/drakkar"
)

// maxVcallsSlots and maxVcallsAddresses are the bounds Drakkar puts on
// --native-vcalls-slot and --native-vcalls-in.
const (
	maxVcallsSlots     = 16
	maxVcallsAddresses = 64
)

// NativeVcallsInput is single-sample only, like --native.
type NativeVcallsInput struct {
	APK string `json:"apk" jsonschema:"absolute path to one APK, or to one raw ELF (.so) recognised by its magic"`

	ELF string `json:"elf,omitempty" jsonschema:"path of the ELF inside the APK (elfs[].path of drakkar_native, the file name for a raw ELF), or *; omitted, * takes every AArch64 ELF"`

	Slots          []string `json:"slots" jsonschema:"required: 1 to 16 hex offsets of the 8-byte load, 0x prefix optional, a leading - allowed (--native-vcalls-slot, always passed attached with =)"`
	In             []string `json:"in,omitempty" jsonschema:"1 to 64 hex addresses, 0x prefix optional (--native-vcalls-in): keep the functions containing one of them"`
	Max            *int     `json:"max,omitempty" jsonschema:"matches Drakkar renders per ELF (--native-vcalls-max); matches_total, functions_total and functions stay exact; omitted, Drakkar's default"`
	FragmentFanout *int     `json:"fragment_fanout,omitempty" jsonschema:"callers above which a jump inside an outlined fragment is shared rather than given to each caller (--native-vcalls-fragment-fanout); omitted, Drakkar's default"`

	OutDir string `json:"out_dir,omitempty" jsonschema:"absolute directory for this call's output; omitted, a fresh directory under the system temp directory is used and its path comes back in report_path"`

	Background bool `json:"background,omitempty" jsonschema:"run as a job detached from this request and answer at once with a job_id; out_dir is then required, and drakkar_job_status gives the outcome"`

	MaxRows        *int `json:"max_rows,omitempty" jsonschema:"how many functions and how many matches to return inline, every ELF together; the whole report stays in report_path"`
	TimeoutSeconds *int `json:"timeout_seconds,omitempty" jsonschema:"override the timeout for this call"`
}

// NativeVcalls runs --native --native-vcalls.
func (s *Service) NativeVcalls(ctx context.Context, in NativeVcallsInput) (*Envelope, error) {
	if err := checkNativeVcalls(in); err != nil {
		return nil, err
	}
	apk, err := s.resolveOne("apk", in.APK)
	if err != nil {
		return nil, err
	}
	out, err := s.begin("native_vcalls", in.OutDir)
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
	// Same class as drakkar_native_find: both walk code.
	timeout := s.timeout(s.timeouts.Diff, in.TimeoutSeconds)
	env, _, err := s.invoke(ctx, out, timeout, nativeVcallsArgs(apk, reportPath, in))
	if err != nil {
		return nil, err
	}
	if err := s.finishNativeVcalls(env, reportPath, ClampRows(in.MaxRows), in); err != nil {
		return nil, err
	}
	return env, nil
}

// checkNativeVcalls checks the form only; Drakkar refuses the rest.
func checkNativeVcalls(in NativeVcallsInput) error {
	if len(in.Slots) == 0 {
		return errors.New("slots is required: 1 to 16 hex offsets")
	}
	distinct := map[int64]bool{}
	for i, o := range in.Slots {
		v, ok := signedHexOffset(o)
		if !ok {
			return fmt.Errorf("slots[%d] %q is not a hex offset (0x optional, - allowed)", i, o)
		}
		distinct[v] = true
	}
	if len(distinct) > maxVcallsSlots {
		return fmt.Errorf("slots has %d distinct values: give 1 to %d", len(distinct), maxVcallsSlots)
	}
	if err := checkHexList("in", in.In, maxVcallsAddresses); err != nil {
		return err
	}
	if err := checkNotNegative("max", in.Max); err != nil {
		return err
	}
	return checkNotNegative("fragment_fanout", in.FragmentFanout)
}

// nativeVcallsArgs joins each list with commas, as Drakkar splits them; a
// negative slot is safe since every value goes attached with '='.
func nativeVcallsArgs(apk, reportPath string, in NativeVcallsInput) *drakkar.Args {
	args := drakkar.New().Positional(apk).Switch("--native").
		Value("--native-vcalls", elfOrStar(in.ELF)).
		Value("--native-vcalls-slot", strings.Join(in.Slots, ","))
	if len(in.In) > 0 {
		args.Value("--native-vcalls-in", strings.Join(in.In, ","))
	}
	return args.Int("--native-vcalls-max", in.Max).
		Int("--native-vcalls-fragment-fanout", in.FragmentFanout).
		JSONReport(reportPath)
}

type nativeVcallsReport struct {
	Vcalls []map[string]any `json:"vcalls"`
	Errors []any            `json:"errors"`
}

// finishNativeVcalls puts every ELF-level field in the head, and the functions
// and the matches of every ELF, whole, in two tails, each cut at maxRows.
func (s *Service) finishNativeVcalls(env *Envelope, path string, maxRows int, in NativeVcallsInput) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		if env.Drakkar.ExitCode != 0 || env.Drakkar.TimedOut {
			noteNativeModeRefusal(env, "--native-vcalls")
			return nil
		}
		return fmt.Errorf("reading the report Drakkar was asked to write at %s: %w", path, err)
	}
	var r nativeVcallsReport
	if err := json.Unmarshal(raw, &r); err != nil {
		return fmt.Errorf("parsing %s: %w", path, err)
	}

	filters := vcallsFilters(in)
	heads := make([]any, 0, len(r.Vcalls))
	var cut, empty []string
	var functions, matches []any
	for _, e := range r.Vcalls {
		heads = append(heads, headWithout(e, "functions", "matches"))
		fns, _ := e["functions"].([]any)
		for _, it := range fns {
			functions = append(functions, nativeRow(e, it, "elf"))
		}
		ms, _ := e["matches"].([]any)
		for _, it := range ms {
			matches = append(matches, nativeRow(e, it, "elf"))
		}
		if e["truncated"] == true {
			cut = append(cut, fmt.Sprintf("matches of %v: Drakkar kept %d of %v, in %v functions (exact totals, functions whole); %s; max raises Drakkar's cap per ELF", e["elf"], len(ms), e["matches_total"], e["functions_total"], filters))
		}
		if e["matches_total"] == float64(0) {
			empty = append(empty, fmt.Sprintf("no match in %v; %s", e["elf"], filters))
		}
	}
	errs := nonNil(r.Errors)

	env.Result = map[string]any{"vcalls": heads}
	env.Tails = map[string]Tail{
		"functions": makeTail(nonNil(functions), maxRows),
		"matches":   makeTail(nonNil(matches), maxRows),
		"errors":    makeTail(errs, len(errs)),
	}
	env.ReportPath = path

	if len(r.Vcalls) == 0 {
		env.note("the report holds no vcalls entry: errors says why")
	}
	for _, c := range cut {
		env.note(c)
	}
	for _, n := range empty {
		env.note(n + ": a load is paired with its blr or br only while the register state holds, and that state is lost at a join, so no match is not proof that no indirect call goes through these slots")
	}
	if len(errs) > 0 {
		env.note(fmt.Sprintf("%d error(s) in the report", len(errs)))
	}
	return nil
}

// vcallsFilters recalls the slots, the filters and max of the call.
func vcallsFilters(in NativeVcallsInput) string {
	f := []string{"slots=" + strings.Join(in.Slots, ",")}
	if len(in.In) > 0 {
		f = append(f, "in="+strings.Join(in.In, ","))
	}
	if in.FragmentFanout != nil {
		f = append(f, "fragment_fanout="+strconv.Itoa(*in.FragmentFanout))
	}
	return filterRecap(f, in.Max)
}
