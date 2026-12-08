package mcptools

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/sebdraven/mcp-drakkar/internal/muninn"
	"github.com/sebdraven/mcp-drakkar/internal/muninn/check"
	"github.com/sebdraven/mcp-drakkar/internal/service"
)

var errMuninnOff = errors.New("Muninn, the reasoning record, is disabled: set " + muninn.EnvVar +
	" in mcp-drakkar's environment to the absolute path of a SQLite file and restart the server; every Drakkar call is then recorded there as an observation, and drakkar-muninn serves the file read-only")

type trace struct {
	svc   *service.Service
	store *muninn.Store
}

// registerTrace adds the trace_* tools. With Muninn off each answers that it
// is disabled and how to turn it on.
func registerTrace(s *mcp.Server, svc *service.Service) {
	t := &trace{svc: svc, store: svc.Muninn()}

	mcp.AddTool(s, &mcp.Tool{
		Name: "trace_session_start",
		Description: "Start a session of Muninn, the reasoning record, for one analysis and make it this connection's current session. A session belongs to the server process, that is the MCP connection, that started it: " +
			"the session this connection had open before, if any, is closed, and sessions of other connections are never touched, so several agents can trace in parallel on the same database. " +
			"From then on every Drakkar call of this connection that writes envelope.json is recorded by the server as an observation of this session, and its envelope carries the observation_id to cite; a background job is recorded in the session it was started in. " +
			"Calls made while this connection has no session are not recorded. Answers with session_id, title and owner_label, the name under which the viewer shows this connection. Needs " + muninn.EnvVar + "; without it every trace_* tool says Muninn is disabled.",
	}, t.sessionStart)

	mcp.AddTool(s, &mcp.Tool{
		Name: "trace_session_resume",
		Description: "Make an open session of Muninn, the reasoning record, this connection's current session again, after a restart of the server or a reconnection: the server process holding a session is identified by a token kept in memory only, so a new process must resume the session to write to it. " +
			"Sessions created before sessions had owners have none and are resumed as is. A session held by another server process is refused, since the server cannot tell whether that process is still alive; force takes the session over, and the other process can then no longer write to it. A closed session cannot be resumed. " +
			"This connection's other open session, if any, stays open. Name the session to resume in session; session_id is still accepted as an alias of it. Answers with session_id, title and owner_label.",
	}, t.sessionResume)

	mcp.AddTool(s, &mcp.Tool{
		Name: "trace_session_close",
		Description: "Close this connection's current session of Muninn, the reasoning record; other connections' sessions are never touched. Drakkar calls made afterwards are no longer recorded and trace_claim refuses until trace_session_start or trace_session_resume gives this connection a session again. " +
			"A background job started in the session and still running then records nothing, and its envelope says so. A closed session stays readable and exportable.",
	}, t.sessionClose)

	mcp.AddTool(s, &mcp.Tool{
		Name: "trace_claim",
		Description: "Record one assertion in this connection's current session; there is no way to write to another connection's session. supports lists observation_id values read from the envelopes of this session's Drakkar calls; derives_from lists claim_id values of earlier claims of this session. " +
			"A claim without support is refused: kind=fact needs at least one observation in supports, kind=inference and kind=conclusion need at least one observation or claim; only a hypothesis may cite nothing. " +
			"An id that does not exist or belongs to another session is refused. " +
			"Each anchor must be read from an observation that actually shows that location, named by its observation_id. " +
			"A java anchor carries the names as read in the DEX, never a deobfuscated or renamed one: class is a descriptor such as Lcom/x/Y;, method a name and descriptor such as a(Ljava/lang/String;)V, with dex, dex_sha256, and apk_sha256 unless the sample is a raw DEX. " +
			"dex and dex_sha256 are read in the cited observation, never guessed: in the dex and dex_sha256 of a node of drakkar_callgraph (nodes or target.nodes), or in the `; dex <name> <sha256>` line of drakkar_disasm named by the class header's `[<dex>]`. " +
			"method comes from a drakkar_callgraph node whose descriptor_form is full, or from the method line of drakkar_disasm; a shorty descriptor is not one. " +
			"dex, dex_sha256, class and method are also read in a ref of drakkar_dex_xrefs, where they name the method holding the reference. " +
			"A native anchor carries elf, elf_sha256, arch and address, the virtual address as Drakkar reports it, load base 0, never rebased, and apk_sha256 unless the sample is a raw ELF. A resource anchor carries apk_sha256 and entry. " +
			"The anchor's sample hash must be the SHA-256 of a file passed to drakkar in the cited observation, which the server hashed: apk_sha256 when given, otherwise dex_sha256 or elf_sha256 of the raw file. " +
			"An observation with no hashed file input, such as a call on a directory, cannot carry an anchor. " +
			"Every SHA-256 is whole, 64 lowercase hex characters. " +
			"Three rules of trace_check are enforced here too: a fact cannot cite a hypothesis in derives_from (R3), record an inference instead; nothing cited may have been created after the claim (R5); derives_from cannot close a cycle (R1). " +
			"A refusal lists every violation; nothing is stored then. A stored claim is never modified: withdraw it with trace_retract.",
	}, t.claim)

	mcp.AddTool(s, &mcp.Tool{
		Name: "trace_retract",
		Description: "Withdraw a claim of this connection's current session. Nothing is edited or deleted: a claim of kind retraction is recorded, its text the reason and its derives_from the retracted claim, " +
			"which from then on has status retracted in the UI and in both exports. A retraction cannot itself be retracted, and a claim is retracted at most once.",
	}, t.retract)

	mcp.AddTool(s, &mcp.Tool{
		Name: "trace_export",
		Description: "Write the full export of a session, for a verifying agent: the session, every observation with its argv, versions, hashes and hashed inputs, every claim with supports, derives_from and status, every anchor and triple. " +
			"It is written as export-<session_id>.json next to the SQLite file of Muninn, the reasoning record; the answer gives its path and the counts, not the content. Any session can be exported, whoever holds it; session omitted means this connection's current session, and session_id is still accepted as an alias of session.",
	}, t.export)

	mcp.AddTool(s, &mcp.Tool{
		Name: "trace_export_annotations",
		Description: "Write the annotation export of a session, for plugins of third-party tools: the targets (APK, DEX and ELF by SHA-256) and one annotation per claim and anchor, with status and a short label. " +
			"Retractions and claims without anchor are left out; they stay in trace_export. Native addresses assume an image base of 0x0. " +
			"It is written as annotations-<session_id>.json next to the SQLite file of Muninn, the reasoning record; the answer gives its path and the counts. Any session can be exported, whoever holds it; session omitted means this connection's current session, and session_id is still accepted as an alias of session.",
	}, t.exportAnnotations)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "trace_check",
		Description: checkDescription(),
	}, t.checkSession)
}

// checkDescription states every rule in the words of the viewer's legend.
func checkDescription() string {
	var b strings.Builder
	b.WriteString("Check a whole session of Muninn, the reasoning record: rules evaluated over its observations, claims and triples, each violation given with its rule, severity, message, the claims and observations involved, and the witness chain that shows it, every id whole; witness_is says how to read the witness (path, cycle, reached, bases or claims). " +
		"Read only. Any session can be checked, whoever holds it; session omitted means this connection's current session, and session_id is still accepted as an alias of session. Rules:\n")
	for _, r := range check.Rules {
		enforced := ""
		if r.Enforced {
			enforced = ", refused by trace_claim"
		}
		fmt.Fprintf(&b, "%s %s (%s%s): %s\n", r.ID, r.Name, r.Severity, enforced, r.Summary)
	}
	b.WriteString("Rules refused by trace_claim are enforced when a claim is stored; claims stored before are never rewritten, and are reported here. " +
		"A warning is not a fault in itself: an open hypothesis is legitimate, and a warning says where the reasoning rests on one, or on something weak or withdrawn; an error is a broken record. " +
		"The answer gives session_id, the counts per rule and severity, exact, and the violations, errors first, cut at max_rows with the exact totals in a note. " +
		"Call it before trace_session_close and before an export meant for another agent.")
	return b.String()
}

type SessionStartInput struct {
	Title string `json:"title" jsonschema:"what this analysis is about: the sample and the question"`
}

// Some clients drop an argument named session_id, hence session; neither is
// required in the schema, and sessionArg reconciles them.
type SessionResumeInput struct {
	Session   string `json:"session,omitempty" jsonschema:"the open session to make this connection's current session"`
	SessionID string `json:"session_id,omitempty" jsonschema:"accepted alias of session"`
	Force     bool   `json:"force,omitempty" jsonschema:"take over a session held by another server process, which can then no longer write to it"`
}

type SessionView struct {
	SessionID  string `json:"session_id"`
	Title      string `json:"title"`
	CreatedAt  string `json:"created_at"`
	ClosedAt   string `json:"closed_at,omitempty"`
	OwnerLabel string `json:"owner_label,omitempty"`
}

type SessionStartOutput struct {
	SessionView
	ClosedPrevious *SessionView `json:"closed_previous,omitempty"`
}

type SessionCloseInput struct{}

type ClaimOutput struct {
	ClaimID   string `json:"claim_id"`
	SessionID string `json:"session_id"`
	CreatedAt string `json:"created_at"`
	Kind      string `json:"kind"`
	Status    string `json:"status"`
}

type RetractInput struct {
	ClaimID string `json:"claim_id" jsonschema:"the claim_id to withdraw"`
	Reason  string `json:"reason" jsonschema:"why it is withdrawn; becomes the text of the retraction"`
}

type RetractOutput struct {
	ClaimID   string `json:"claim_id"`
	Retracted string `json:"retracted"`
	SessionID string `json:"session_id"`
	CreatedAt string `json:"created_at"`
}

type ExportInput struct {
	Session   string `json:"session,omitempty" jsonschema:"the session to export, whoever holds it; omitted, this connection's current session"`
	SessionID string `json:"session_id,omitempty" jsonschema:"accepted alias of session"`
}

// sessionArg is the id given in session or in its alias session_id, "" if
// neither.
func sessionArg(session, sessionID string) (string, error) {
	if session != "" && sessionID != "" && session != sessionID {
		return "", fmt.Errorf("session %q and session_id %q name different sessions: give one of them", session, sessionID)
	}
	if session != "" {
		return session, nil
	}
	return sessionID, nil
}

type CheckInput struct {
	Session   string `json:"session,omitempty" jsonschema:"the session to check, whoever holds it; omitted, this connection's current session"`
	SessionID string `json:"session_id,omitempty" jsonschema:"accepted alias of session"`
	MaxRows   *int   `json:"max_rows,omitempty" jsonschema:"how many violations to return inline, errors first; the counts and the note stay exact"`
}

type ExportOutput struct {
	Path      string        `json:"path"`
	SessionID string        `json:"session_id"`
	Counts    muninn.Counts `json:"counts"`
}

type AnnotationsCounts struct {
	Targets     int `json:"targets"`
	Annotations int `json:"annotations"`
}

type AnnotationsOutput struct {
	Path      string            `json:"path"`
	SessionID string            `json:"session_id"`
	Counts    AnnotationsCounts `json:"counts"`
}

func view(s *muninn.Session) SessionView {
	return SessionView{SessionID: s.ID, Title: s.Title, CreatedAt: s.CreatedAt, ClosedAt: s.ClosedAt, OwnerLabel: s.OwnerLabel}
}

// clientName reads the client name and version of the initialize request.
func clientName(req *mcp.CallToolRequest) string {
	if req == nil || req.Session == nil {
		return "unknown client"
	}
	p := req.Session.InitializeParams()
	if p == nil || p.ClientInfo == nil || p.ClientInfo.Name == "" {
		return "unknown client"
	}
	if p.ClientInfo.Version == "" {
		return p.ClientInfo.Name
	}
	return p.ClientInfo.Name + "/" + p.ClientInfo.Version
}

func (t *trace) sessionStart(ctx context.Context, req *mcp.CallToolRequest, in SessionStartInput) (*mcp.CallToolResult, *SessionStartOutput, error) {
	if t.store == nil {
		return nil, nil, errMuninnOff
	}
	started, closed, err := t.store.StartSession(ctx, t.svc.MuninnOwner(), t.svc.MuninnOwnerLabel(clientName(req)), in.Title)
	if err != nil {
		return nil, nil, err
	}
	t.svc.SetCurrentSession(started.ID)
	out := &SessionStartOutput{SessionView: view(started)}
	if closed != nil {
		v := view(closed)
		out.ClosedPrevious = &v
	}
	return nil, out, nil
}

func (t *trace) sessionResume(ctx context.Context, req *mcp.CallToolRequest, in SessionResumeInput) (*mcp.CallToolResult, *SessionView, error) {
	if t.store == nil {
		return nil, nil, errMuninnOff
	}
	id, err := sessionArg(in.Session, in.SessionID)
	if err != nil {
		return nil, nil, err
	}
	if id == "" {
		return nil, nil, errors.New("session is required: the id of the open session to resume")
	}
	sess, err := t.store.ResumeSession(ctx, t.svc.MuninnOwner(), t.svc.MuninnOwnerLabel(clientName(req)), id, in.Force)
	if err != nil {
		return nil, nil, err
	}
	t.svc.SetCurrentSession(sess.ID)
	v := view(sess)
	return nil, &v, nil
}

func (t *trace) sessionClose(ctx context.Context, _ *mcp.CallToolRequest, _ SessionCloseInput) (*mcp.CallToolResult, *SessionView, error) {
	if t.store == nil {
		return nil, nil, errMuninnOff
	}
	id := t.svc.CurrentSession()
	sess, err := t.store.CloseSession(ctx, t.svc.MuninnOwner(), id)
	if err == nil || errors.Is(err, muninn.ErrSessionClosed) || errors.Is(err, muninn.ErrNotOwner) {
		t.svc.ClearCurrentSession(id)
	}
	if err != nil {
		return nil, nil, err
	}
	v := view(sess)
	return nil, &v, nil
}

func (t *trace) claim(ctx context.Context, _ *mcp.CallToolRequest, in muninn.ClaimInput) (*mcp.CallToolResult, *ClaimOutput, error) {
	if t.store == nil {
		return nil, nil, errMuninnOff
	}
	c, err := t.store.AddClaim(ctx, t.svc.MuninnOwner(), t.svc.CurrentSession(), in)
	if err != nil {
		return nil, nil, err
	}
	return nil, &ClaimOutput{ClaimID: c.ID, SessionID: c.SessionID, CreatedAt: c.CreatedAt, Kind: c.Kind, Status: c.Status}, nil
}

func (t *trace) retract(ctx context.Context, _ *mcp.CallToolRequest, in RetractInput) (*mcp.CallToolResult, *RetractOutput, error) {
	if t.store == nil {
		return nil, nil, errMuninnOff
	}
	c, err := t.store.Retract(ctx, t.svc.MuninnOwner(), t.svc.CurrentSession(), in.ClaimID, in.Reason)
	if err != nil {
		return nil, nil, err
	}
	return nil, &RetractOutput{ClaimID: c.ID, Retracted: in.ClaimID, SessionID: c.SessionID, CreatedAt: c.CreatedAt}, nil
}

// session is the session to export: any one by id, else the current one.
func (t *trace) session(ctx context.Context, id string) (*muninn.Session, error) {
	if id == "" {
		id = t.svc.CurrentSession()
	}
	if id == "" {
		return nil, muninn.ErrNoActiveSession
	}
	return t.store.Session(ctx, id)
}

func (t *trace) export(ctx context.Context, _ *mcp.CallToolRequest, in ExportInput) (*mcp.CallToolResult, *ExportOutput, error) {
	if t.store == nil {
		return nil, nil, errMuninnOff
	}
	id, err := sessionArg(in.Session, in.SessionID)
	if err != nil {
		return nil, nil, err
	}
	sess, err := t.session(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	ex, err := t.store.Export(ctx, sess.ID, muninn.ExporterServer)
	if err != nil {
		return nil, nil, err
	}
	path := muninn.ExportPath(t.store.Path(), sess.ID)
	if err := muninn.WriteJSON(path, ex); err != nil {
		return nil, nil, err
	}
	return nil, &ExportOutput{Path: path, SessionID: sess.ID, Counts: ex.Counts()}, nil
}

func (t *trace) exportAnnotations(ctx context.Context, _ *mcp.CallToolRequest, in ExportInput) (*mcp.CallToolResult, *AnnotationsOutput, error) {
	if t.store == nil {
		return nil, nil, errMuninnOff
	}
	id, err := sessionArg(in.Session, in.SessionID)
	if err != nil {
		return nil, nil, err
	}
	sess, err := t.session(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	an, err := t.store.Annotations(ctx, sess.ID, muninn.ExporterServer)
	if err != nil {
		return nil, nil, err
	}
	path := muninn.AnnotationsPath(t.store.Path(), sess.ID)
	if err := muninn.WriteJSON(path, an); err != nil {
		return nil, nil, err
	}
	return nil, &AnnotationsOutput{Path: path, SessionID: sess.ID, Counts: AnnotationsCounts{Targets: len(an.Targets), Annotations: len(an.Annotations)}}, nil
}

func (t *trace) checkSession(ctx context.Context, _ *mcp.CallToolRequest, in CheckInput) (*mcp.CallToolResult, *check.Report, error) {
	if t.store == nil {
		return nil, nil, errMuninnOff
	}
	id, err := sessionArg(in.Session, in.SessionID)
	if err != nil {
		return nil, nil, err
	}
	sess, err := t.session(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	rep, err := check.Session(ctx, t.store, sess.ID)
	if err != nil {
		return nil, nil, err
	}
	return nil, rep.Cut(service.ClampRows(in.MaxRows)), nil
}
