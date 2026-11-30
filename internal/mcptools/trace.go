package mcptools

import (
	"context"
	"errors"

	"github.com/modelcontextprotocol/go-sdk/mcp"
<<<<<<< Updated upstream
	"github.com/sebdraven/mcp-drakkar/internal/ledger"
)

var errLedgerOff = errors.New("the reasoning ledger is disabled: set " + ledger.EnvVar +
	" in mcp-drakkar's environment to the absolute path of a SQLite file and restart the server; every Drakkar call is then recorded there as an observation, and drakkar-ledger serves the file read-only")

type trace struct{ store *ledger.Store }

// registerTrace adds the trace_* tools. With a nil store each answers that the
// ledger is disabled and how to turn it on.
func registerTrace(s *mcp.Server, store *ledger.Store) {
	t := &trace{store: store}

	mcp.AddTool(s, &mcp.Tool{
		Name: "trace_session_start",
		Description: "Start a reasoning-ledger session for one analysis and make it the active one; the session active before, if any, is closed. " +
			"From then on every Drakkar call that writes envelope.json is recorded by the server as an observation of this session, and its envelope carries the observation_id to cite. " +
			"Calls made while no session is active are not recorded. Needs " + ledger.EnvVar + "; without it every trace_* tool says the ledger is disabled.",
	}, t.sessionStart)

	mcp.AddTool(s, &mcp.Tool{
		Name: "trace_session_close",
		Description: "Close the active reasoning-ledger session. Drakkar calls made afterwards are no longer recorded and trace_claim refuses until trace_session_start opens another. " +
			"A closed session stays readable and exportable.",
	}, t.sessionClose)

	mcp.AddTool(s, &mcp.Tool{
		Name: "trace_claim",
		Description: "Record one assertion in the active session. supports lists observation_id values read from the envelopes of this session's Drakkar calls; derives_from lists claim_id values of earlier claims of this session. " +
			"A claim without support is refused: kind=fact needs at least one observation in supports, kind=inference and kind=conclusion need at least one observation or claim; only a hypothesis may cite nothing. " +
			"An id that does not exist or belongs to another session is refused. " +
			"Each anchor must be read from an observation that actually shows that location, named by its observation_id. " +
			"A java anchor carries the names as read in the DEX, never a deobfuscated or renamed one: class is a descriptor such as Lcom/x/Y;, method a name and descriptor such as a(Ljava/lang/String;)V, with dex, dex_sha256, and apk_sha256 unless the sample is a raw DEX. " +
			"A native anchor carries elf, elf_sha256, arch and address, the virtual address as Drakkar reports it, load base 0, never rebased, and apk_sha256 unless the sample is a raw ELF. A resource anchor carries apk_sha256 and entry. " +
			"The anchor's sample hash must be the SHA-256 of a file passed to drakkar in the cited observation, which the server hashed: apk_sha256 when given, otherwise dex_sha256 or elf_sha256 of the raw file. " +
			"An observation with no hashed file input, such as a call on a directory, cannot carry an anchor. " +
			"Every SHA-256 is whole, 64 lowercase hex characters. A refusal lists every violation; nothing is stored then. A stored claim is never modified: withdraw it with trace_retract.",
	}, t.claim)

	mcp.AddTool(s, &mcp.Tool{
		Name: "trace_retract",
		Description: "Withdraw a claim of the active session. Nothing is edited or deleted: a claim of kind retraction is recorded, its text the reason and its derives_from the retracted claim, " +
			"which from then on has status retracted in the UI and in both exports. A retraction cannot itself be retracted, and a claim is retracted at most once.",
	}, t.retract)

	mcp.AddTool(s, &mcp.Tool{
		Name: "trace_export",
		Description: "Write the full export of a session, for a verifying agent: the session, every observation with its argv, versions, hashes and hashed inputs, every claim with supports, derives_from and status, every anchor and triple. " +
			"It is written as export-<session_id>.json next to the ledger file; the answer gives its path and the counts, not the content. session_id omitted means the active session.",
	}, t.export)

	mcp.AddTool(s, &mcp.Tool{
		Name: "trace_export_annotations",
		Description: "Write the annotation export of a session, for plugins of third-party tools: the targets (APK, DEX and ELF by SHA-256) and one annotation per claim and anchor, with status and a short label. " +
			"Retractions and claims without anchor are left out; they stay in trace_export. Native addresses assume an image base of 0x0. " +
			"It is written as annotations-<session_id>.json next to the ledger file; the answer gives its path and the counts. session_id omitted means the active session.",
	}, t.exportAnnotations)
}

type SessionStartInput struct {
	Title string `json:"title" jsonschema:"what this analysis is about: the sample and the question"`
}

type SessionView struct {
	SessionID string `json:"session_id"`
	Title     string `json:"title"`
	CreatedAt string `json:"created_at"`
	ClosedAt  string `json:"closed_at,omitempty"`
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
	SessionID string `json:"session_id,omitempty" jsonschema:"the session to export; omitted, the active session"`
}

type ExportOutput struct {
	Path      string        `json:"path"`
	SessionID string        `json:"session_id"`
	Counts    ledger.Counts `json:"counts"`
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

func view(s *ledger.Session) SessionView {
	return SessionView{SessionID: s.ID, Title: s.Title, CreatedAt: s.CreatedAt, ClosedAt: s.ClosedAt}
}

func (t *trace) sessionStart(ctx context.Context, _ *mcp.CallToolRequest, in SessionStartInput) (*mcp.CallToolResult, *SessionStartOutput, error) {
	if t.store == nil {
		return nil, nil, errLedgerOff
	}
	started, closed, err := t.store.StartSession(ctx, in.Title)
	if err != nil {
		return nil, nil, err
	}
	out := &SessionStartOutput{SessionView: view(started)}
	if closed != nil {
		v := view(closed)
		out.ClosedPrevious = &v
	}
	return nil, out, nil
}

func (t *trace) sessionClose(ctx context.Context, _ *mcp.CallToolRequest, _ SessionCloseInput) (*mcp.CallToolResult, *SessionView, error) {
	if t.store == nil {
		return nil, nil, errLedgerOff
	}
	sess, err := t.store.CloseSession(ctx)
	if err != nil {
		return nil, nil, err
	}
	v := view(sess)
	return nil, &v, nil
}

func (t *trace) claim(ctx context.Context, _ *mcp.CallToolRequest, in ledger.ClaimInput) (*mcp.CallToolResult, *ClaimOutput, error) {
	if t.store == nil {
		return nil, nil, errLedgerOff
	}
	c, err := t.store.AddClaim(ctx, in)
	if err != nil {
		return nil, nil, err
	}
	return nil, &ClaimOutput{ClaimID: c.ID, SessionID: c.SessionID, CreatedAt: c.CreatedAt, Kind: c.Kind, Status: c.Status}, nil
}

func (t *trace) retract(ctx context.Context, _ *mcp.CallToolRequest, in RetractInput) (*mcp.CallToolResult, *RetractOutput, error) {
	if t.store == nil {
		return nil, nil, errLedgerOff
	}
	c, err := t.store.Retract(ctx, in.ClaimID, in.Reason)
	if err != nil {
		return nil, nil, err
	}
	return nil, &RetractOutput{ClaimID: c.ID, Retracted: in.ClaimID, SessionID: c.SessionID, CreatedAt: c.CreatedAt}, nil
}

func (t *trace) session(ctx context.Context, id string) (*ledger.Session, error) {
	if id == "" {
		return t.store.ActiveSession(ctx)
	}
	return t.store.Session(ctx, id)
}

func (t *trace) export(ctx context.Context, _ *mcp.CallToolRequest, in ExportInput) (*mcp.CallToolResult, *ExportOutput, error) {
	if t.store == nil {
		return nil, nil, errLedgerOff
	}
	sess, err := t.session(ctx, in.SessionID)
	if err != nil {
		return nil, nil, err
	}
	ex, err := t.store.Export(ctx, sess.ID, ledger.ExporterServer)
	if err != nil {
		return nil, nil, err
	}
	path := ledger.ExportPath(t.store.Path(), sess.ID)
	if err := ledger.WriteJSON(path, ex); err != nil {
		return nil, nil, err
	}
	return nil, &ExportOutput{Path: path, SessionID: sess.ID, Counts: ex.Counts()}, nil
}

func (t *trace) exportAnnotations(ctx context.Context, _ *mcp.CallToolRequest, in ExportInput) (*mcp.CallToolResult, *AnnotationsOutput, error) {
	if t.store == nil {
		return nil, nil, errLedgerOff
	}
	sess, err := t.session(ctx, in.SessionID)
	if err != nil {
		return nil, nil, err
	}
	an, err := t.store.Annotations(ctx, sess.ID, ledger.ExporterServer)
	if err != nil {
		return nil, nil, err
	}
	path := ledger.AnnotationsPath(t.store.Path(), sess.ID)
	if err := ledger.WriteJSON(path, an); err != nil {
||||||| Stash base
=======
	"github.com/sebdraven/mcp-drakkar/internal/muninn"
)

var errMuninnOff = errors.New("Muninn, the reasoning record, is disabled: set " + muninn.EnvVar +
	" in mcp-drakkar's environment to the absolute path of a SQLite file and restart the server; every Drakkar call is then recorded there as an observation, and drakkar-muninn serves the file read-only")

type trace struct{ store *muninn.Store }

// registerTrace adds the trace_* tools. With a nil store each answers that the
// Muninn is disabled and how to turn it on.
func registerTrace(s *mcp.Server, store *muninn.Store) {
	t := &trace{store: store}

	mcp.AddTool(s, &mcp.Tool{
		Name: "trace_session_start",
		Description: "Start a session of Muninn, the reasoning record, for one analysis and make it the active one; the session active before, if any, is closed. " +
			"From then on every Drakkar call that writes envelope.json is recorded by the server as an observation of this session, and its envelope carries the observation_id to cite. " +
			"Calls made while no session is active are not recorded. Needs " + muninn.EnvVar + "; without it every trace_* tool says Muninn is disabled.",
	}, t.sessionStart)

	mcp.AddTool(s, &mcp.Tool{
		Name: "trace_session_close",
		Description: "Close the active session of Muninn, the reasoning record. Drakkar calls made afterwards are no longer recorded and trace_claim refuses until trace_session_start opens another. " +
			"A closed session stays readable and exportable.",
	}, t.sessionClose)

	mcp.AddTool(s, &mcp.Tool{
		Name: "trace_claim",
		Description: "Record one assertion in the active session. supports lists observation_id values read from the envelopes of this session's Drakkar calls; derives_from lists claim_id values of earlier claims of this session. " +
			"A claim without support is refused: kind=fact needs at least one observation in supports, kind=inference and kind=conclusion need at least one observation or claim; only a hypothesis may cite nothing. " +
			"An id that does not exist or belongs to another session is refused. " +
			"Each anchor must be read from an observation that actually shows that location, named by its observation_id. " +
			"A java anchor carries the names as read in the DEX, never a deobfuscated or renamed one: class is a descriptor such as Lcom/x/Y;, method a name and descriptor such as a(Ljava/lang/String;)V, with dex, dex_sha256, and apk_sha256 unless the sample is a raw DEX. " +
			"A native anchor carries elf, elf_sha256, arch and address, the virtual address as Drakkar reports it, load base 0, never rebased, and apk_sha256 unless the sample is a raw ELF. A resource anchor carries apk_sha256 and entry. " +
			"The anchor's sample hash must be the SHA-256 of a file passed to drakkar in the cited observation, which the server hashed: apk_sha256 when given, otherwise dex_sha256 or elf_sha256 of the raw file. " +
			"An observation with no hashed file input, such as a call on a directory, cannot carry an anchor. " +
			"Every SHA-256 is whole, 64 lowercase hex characters. A refusal lists every violation; nothing is stored then. A stored claim is never modified: withdraw it with trace_retract.",
	}, t.claim)

	mcp.AddTool(s, &mcp.Tool{
		Name: "trace_retract",
		Description: "Withdraw a claim of the active session. Nothing is edited or deleted: a claim of kind retraction is recorded, its text the reason and its derives_from the retracted claim, " +
			"which from then on has status retracted in the UI and in both exports. A retraction cannot itself be retracted, and a claim is retracted at most once.",
	}, t.retract)

	mcp.AddTool(s, &mcp.Tool{
		Name: "trace_export",
		Description: "Write the full export of a session, for a verifying agent: the session, every observation with its argv, versions, hashes and hashed inputs, every claim with supports, derives_from and status, every anchor and triple. " +
			"It is written as export-<session_id>.json next to the SQLite file of Muninn, the reasoning record; the answer gives its path and the counts, not the content. session_id omitted means the active session.",
	}, t.export)

	mcp.AddTool(s, &mcp.Tool{
		Name: "trace_export_annotations",
		Description: "Write the annotation export of a session, for plugins of third-party tools: the targets (APK, DEX and ELF by SHA-256) and one annotation per claim and anchor, with status and a short label. " +
			"Retractions and claims without anchor are left out; they stay in trace_export. Native addresses assume an image base of 0x0. " +
			"It is written as annotations-<session_id>.json next to the SQLite file of Muninn, the reasoning record; the answer gives its path and the counts. session_id omitted means the active session.",
	}, t.exportAnnotations)
}

type SessionStartInput struct {
	Title string `json:"title" jsonschema:"what this analysis is about: the sample and the question"`
}

type SessionView struct {
	SessionID string `json:"session_id"`
	Title     string `json:"title"`
	CreatedAt string `json:"created_at"`
	ClosedAt  string `json:"closed_at,omitempty"`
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
	SessionID string `json:"session_id,omitempty" jsonschema:"the session to export; omitted, the active session"`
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
	return SessionView{SessionID: s.ID, Title: s.Title, CreatedAt: s.CreatedAt, ClosedAt: s.ClosedAt}
}

func (t *trace) sessionStart(ctx context.Context, _ *mcp.CallToolRequest, in SessionStartInput) (*mcp.CallToolResult, *SessionStartOutput, error) {
	if t.store == nil {
		return nil, nil, errMuninnOff
	}
	started, closed, err := t.store.StartSession(ctx, in.Title)
	if err != nil {
		return nil, nil, err
	}
	out := &SessionStartOutput{SessionView: view(started)}
	if closed != nil {
		v := view(closed)
		out.ClosedPrevious = &v
	}
	return nil, out, nil
}

func (t *trace) sessionClose(ctx context.Context, _ *mcp.CallToolRequest, _ SessionCloseInput) (*mcp.CallToolResult, *SessionView, error) {
	if t.store == nil {
		return nil, nil, errMuninnOff
	}
	sess, err := t.store.CloseSession(ctx)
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
	c, err := t.store.AddClaim(ctx, in)
	if err != nil {
		return nil, nil, err
	}
	return nil, &ClaimOutput{ClaimID: c.ID, SessionID: c.SessionID, CreatedAt: c.CreatedAt, Kind: c.Kind, Status: c.Status}, nil
}

func (t *trace) retract(ctx context.Context, _ *mcp.CallToolRequest, in RetractInput) (*mcp.CallToolResult, *RetractOutput, error) {
	if t.store == nil {
		return nil, nil, errMuninnOff
	}
	c, err := t.store.Retract(ctx, in.ClaimID, in.Reason)
	if err != nil {
		return nil, nil, err
	}
	return nil, &RetractOutput{ClaimID: c.ID, Retracted: in.ClaimID, SessionID: c.SessionID, CreatedAt: c.CreatedAt}, nil
}

func (t *trace) session(ctx context.Context, id string) (*muninn.Session, error) {
	if id == "" {
		return t.store.ActiveSession(ctx)
	}
	return t.store.Session(ctx, id)
}

func (t *trace) export(ctx context.Context, _ *mcp.CallToolRequest, in ExportInput) (*mcp.CallToolResult, *ExportOutput, error) {
	if t.store == nil {
		return nil, nil, errMuninnOff
	}
	sess, err := t.session(ctx, in.SessionID)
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
	sess, err := t.session(ctx, in.SessionID)
	if err != nil {
		return nil, nil, err
	}
	an, err := t.store.Annotations(ctx, sess.ID, muninn.ExporterServer)
	if err != nil {
		return nil, nil, err
	}
	path := muninn.AnnotationsPath(t.store.Path(), sess.ID)
	if err := muninn.WriteJSON(path, an); err != nil {
>>>>>>> Stashed changes
		return nil, nil, err
	}
	return nil, &AnnotationsOutput{Path: path, SessionID: sess.ID, Counts: AnnotationsCounts{Targets: len(an.Targets), Annotations: len(an.Annotations)}}, nil
}
