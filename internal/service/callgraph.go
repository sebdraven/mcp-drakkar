package service

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"unicode"

	"github.com/sebdraven/mcp-drakkar/internal/drakkar"
)

// callgraphClassRe is the class rule of a Muninn java anchor.
var callgraphClassRe = regexp.MustCompile(`^L[^;\s()\[]+;$`)

// callgraphInline stays in the head: target.nodes holds at most one node,
// target.defined_descriptors the overloads of one name. Node objects pass
// whole, dex, dex_sha256, shadowed_in and descriptor_form included.
var callgraphInline = []string{"target.nodes", "target.defined_descriptors"}

// CallgraphInput drives --callgraph. Class and method take the values of the
// class and method fields of a Muninn java anchor.
type CallgraphInput struct {
	Path string `json:"path" jsonschema:"absolute path to one APK or raw DEX, recognised by content rather than by extension"`

	Class  string `json:"class" jsonschema:"class descriptor as read in the DEX, for example Lcom/x/Y; - the class field of a Muninn java anchor"`
	Method string `json:"method" jsonschema:"method name and descriptor as read in the DEX, for example a(Ljava/lang/String;)V, or the name alone - the method field of a Muninn java anchor"`

	Depth     *int   `json:"depth,omitempty" jsonschema:"how many call levels to walk from the method (--callgraph-depth); omitted, Drakkar's default"`
	Direction string `json:"direction,omitempty" jsonschema:"callers, callees or both (--callgraph-direction); omitted, Drakkar's default"`
	MaxNodes  *int   `json:"max_nodes,omitempty" jsonschema:"how many nodes Drakkar keeps before it stops expanding (--callgraph-max-nodes); omitted, Drakkar's default"`

	OutDir string `json:"out_dir,omitempty" jsonschema:"absolute directory for this call's output; omitted, a fresh directory under the system temp directory is used and its path comes back in report_path"`

	Background bool `json:"background,omitempty" jsonschema:"run as a job detached from this request and answer at once with a job_id; out_dir is then required, and drakkar_job_status gives the outcome"`

	MaxRows        *int `json:"max_rows,omitempty" jsonschema:"how many rows of nodes, edges and roots.paths, each, to return inline; the whole report stays in report_path"`
	TimeoutSeconds *int `json:"timeout_seconds,omitempty" jsonschema:"override the timeout for this call"`
}

// Callgraph runs --callgraph.
func (s *Service) Callgraph(ctx context.Context, in CallgraphInput) (*Envelope, error) {
	if err := checkCallgraph(in); err != nil {
		return nil, err
	}
	input, err := s.resolveOne("path", in.Path)
	if err != nil {
		return nil, err
	}
	out, err := s.begin("callgraph", in.OutDir)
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
	// Same class as drakkar_probe_api: both build the call graph.
	timeout := s.timeout(s.timeouts.Diff, in.TimeoutSeconds)
	env, _, err := s.invoke(ctx, out, timeout, callgraphArgs(input, reportPath, in))
	if err != nil {
		return nil, err
	}
	if err := s.finishJSON(env, reportPath, "", callgraphInline, ClampRows(in.MaxRows)); err != nil {
		return nil, err
	}
	noteCallgraph(env)
	return env, nil
}

// checkCallgraph checks the form only; Drakkar refuses the rest.
func checkCallgraph(in CallgraphInput) error {
	if in.Class == "" {
		return errors.New("class is required: a DEX class descriptor such as Lcom/x/Y;")
	}
	if !callgraphClassRe.MatchString(in.Class) {
		return fmt.Errorf("class %q is not a DEX class descriptor such as Lcom/x/Y;", in.Class)
	}
	if in.Method == "" {
		return errors.New("method is required: a name and descriptor such as a(Ljava/lang/String;)V, or a name alone")
	}
	if strings.ContainsFunc(in.Method, unicode.IsSpace) {
		return fmt.Errorf("method %q contains a space", in.Method)
	}
	if strings.Contains(in.Method, "->") {
		return fmt.Errorf("method %q contains ->: give the class in class and the method alone in method", in.Method)
	}
	if in.Depth != nil && *in.Depth < 0 {
		return fmt.Errorf("depth %d is negative", *in.Depth)
	}
	if in.MaxNodes != nil && *in.MaxNodes < 1 {
		return fmt.Errorf("max_nodes %d is below 1: the cap counts the target itself, and Drakkar refuses 0", *in.MaxNodes)
	}
	return nil
}

// callgraphArgs builds --callgraph=<class>-><method>.
func callgraphArgs(input, reportPath string, in CallgraphInput) *drakkar.Args {
	return drakkar.New().Positional(input).
		Value("--callgraph", in.Class+"->"+in.Method).
		Int("--callgraph-depth", in.Depth).
		ValueIf("--callgraph-direction", in.Direction).
		Int("--callgraph-max-nodes", in.MaxNodes).
		JSONReport(reportPath)
}

// noteCallgraph reads the head finishJSON left and says how to read it.
func noteCallgraph(env *Envelope) {
	head, ok := env.Result.(map[string]any)
	if !ok {
		noteCallgraphRefusal(env)
		return
	}
	target := mapOf(head["target"])
	defined := callgraphDefined(target)
	if target["found"] == false {
		const notNode = "target.found is false: the method is not a node of the call graph, so nodes and edges say nothing about it"
		if len(defined) == 0 {
			env.note(notNode + "; target.defined_descriptors is empty, so no method of that class and name is defined in the DEX Drakkar read; check class and method against the DEX (drakkar_disasm)")
		} else {
			env.note(fmt.Sprintf("%s; target.defined_descriptors is not empty (%s), so the method is defined in the DEX but has no edge at all: it calls nothing Drakkar resolves and no invoke-* references it, which is not a proof that it is never called (drakkar_legend, topic callgraph)", notNode, strings.Join(defined, ", ")))
		}
	}
	if head["truncated"] == true {
		env.note(fmt.Sprintf("Drakkar stopped expanding the slice at its node cap: frontier_remaining = %v nodes were left unexplored; max_nodes raises the cap", head["frontier_remaining"]))
	}
	if len(defined) >= 2 {
		env.note(fmt.Sprintf("the %d overloads of this name are one node (%s): Drakkar keys nodes on class->name, so their callers and callees are mixed in the slice, and giving the descriptor does not separate them; target.defined_descriptors lists the overloads actually defined in the DEX", len(defined), strings.Join(defined, ", ")))
	}
	if target["descriptor_matches"] == false {
		env.note("descriptor_matches is false: the descriptor given is not the one the node carries, which is the descriptor of the method's first appearance in the graph; this does NOT mean the overload is absent, target.defined_descriptors says whether it is defined in the DEX")
	}
	nodes, _ := target["nodes"].([]any)
	for _, v := range nodes {
		if n, ok := v.(map[string]any); ok {
			noteCallgraphAnchor(env, n)
		}
	}
	noteCallgraphShorty(env)
}

// noteCallgraphAnchor says what the target node gives a java anchor.
func noteCallgraphAnchor(env *Envelope, n map[string]any) {
	sig := n["signature"]
	if _, ok := n["descriptor_form"]; !ok {
		env.note(fmt.Sprintf("target node %v has no descriptor_form, dex or dex_sha256: this drakkar predates them; read dex and dex_sha256 of a java anchor in the `; dex` lines of drakkar_disasm, and its method on drakkar_disasm's method line, never guess them", sig))
		return
	}
	if n["descriptor_form"] == "shorty" {
		env.note(fmt.Sprintf("target node %v has descriptor_form shorty: its descriptor is not the DEX descriptor, so it is not the method of a java anchor; read the method line of %v with drakkar_disasm", sig, n["class"]))
	}
	if list, _ := n["shadowed_in"].([]any); len(list) > 0 {
		names := make([]string, 0, len(list))
		for _, v := range list {
			if d, ok := v.(map[string]any); ok {
				names = append(names, fmt.Sprint(d["dex"]))
			}
		}
		env.note(fmt.Sprintf("class %v is also defined in %s (shadowed_in): the node was read from %v, which is the dex, with its dex_sha256, that a java anchor on it names", n["class"], strings.Join(names, ", "), n["dex"]))
	}
}

// noteCallgraphShorty counts the shorty descriptors among the defined nodes
// returned; an external node is always shorty, so it is not counted.
func noteCallgraphShorty(env *Envelope) {
	tail, ok := env.Tails["nodes"]
	if !ok {
		return
	}
	defined, shorty := 0, 0
	for _, v := range tail.Items {
		n, ok := v.(map[string]any)
		if !ok || n["external"] != false {
			continue
		}
		defined++
		if n["descriptor_form"] == "shorty" {
			shorty++
		}
	}
	if shorty > 0 {
		env.note(fmt.Sprintf("%d of the %d defined nodes returned have descriptor_form shorty: their descriptor is not an anchor's method; drakkar_disasm gives the full one", shorty, defined))
	}
}

// callgraphDefined reads target.defined_descriptors, kept inline by Callgraph.
func callgraphDefined(target map[string]any) []string {
	list, _ := target["defined_descriptors"].([]any)
	out := make([]string, 0, len(list))
	for _, v := range list {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// noteCallgraphRefusal relays Drakkar's own message when it wrote no report.
func noteCallgraphRefusal(env *Envelope) {
	if env.Drakkar.ExitCode == 0 {
		return
	}
	if strings.Contains(env.Stderr.Text, "unexpected argument '--callgraph") {
		env.note("this drakkar does not know --callgraph: it predates the mode; drakkar_version shows which one is on PATH")
	}
	if line := errorLine(env.Stderr.Text); line != "" {
		env.note("Drakkar's message, verbatim: " + line)
	}
}
