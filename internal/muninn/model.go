package muninn

const (
	KindFact       = "fact"
	KindInference  = "inference"
	KindHypothesis = "hypothesis"
	KindConclusion = "conclusion"
	KindRetraction = "retraction"

	StatusActive    = "active"
	StatusRetracted = "retracted"

	AnchorJava     = "java"
	AnchorNative   = "native"
	AnchorResource = "resource"

	OriginApp        = "app"
	OriginThirdParty = "third_party"
	OriginUnknown    = "unknown"

	IntegrityOK       = "ok"
	IntegrityMissing  = "missing"
	IntegrityMismatch = "mismatch"

	EdgeSupports = "supports"
	EdgeDerives  = "derives"
	EdgeRetracts = "retracts"
)

type Session struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	CreatedAt string `json:"created_at"`
	ClosedAt  string `json:"closed_at,omitempty"`

	// OwnerLabel names the server process that holds the session, for display.
	OwnerLabel string `json:"owner_label,omitempty"`

	// owner is the token that lets a process write; it never leaves the store.
	owner string
}

type Counts struct {
	Observations int `json:"observations"`
	Claims       int `json:"claims"`
	Anchors      int `json:"anchors"`
	Triples      int `json:"triples"`
}

type SessionSummary struct {
	Session
	Counts Counts `json:"counts"`
}

// Observation is one Drakkar call as the server recorded it.
type Observation struct {
	ID             string   `json:"id"`
	SessionID      string   `json:"session_id"`
	CreatedAt      string   `json:"created_at"`
	Tool           string   `json:"tool"`
	JobID          string   `json:"job_id,omitempty"`
	Argv           []string `json:"argv"`
	DrakkarVersion string   `json:"drakkar_version"`
	ServerVersion  string   `json:"server_version"`
	ExitCode       int      `json:"exit_code"`
	Complete       bool     `json:"complete"`
	TimedOut       bool     `json:"timed_out"`
	Cancelled      bool     `json:"cancelled"`
	OutDir         string   `json:"out_dir"`
	ReportPath     string   `json:"report_path,omitempty"`
	EnvelopeSHA256 string   `json:"envelope_sha256"`
	ReportSHA256   string   `json:"report_sha256,omitempty"`
	Inputs         []Input  `json:"inputs"`
}

// Input is an argv element that named an existing regular file outside out_dir.
type Input struct {
	ArgvIndex int    `json:"argv_index"`
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
}

// ClaimInput is what the model submits to trace_claim.
type ClaimInput struct {
	Text        string        `json:"text" jsonschema:"the assertion, in one or a few sentences"`
	Kind        string        `json:"kind" jsonschema:"one of fact, inference, hypothesis, conclusion, retraction"`
	Confidence  string        `json:"confidence,omitempty" jsonschema:"low, medium or high; omit when not assessed"`
	Supports    []string      `json:"supports,omitempty" jsonschema:"observation_id values read from the envelopes of this session's Drakkar calls"`
	DerivesFrom []string      `json:"derives_from,omitempty" jsonschema:"claim_id values of earlier claims of this session that this claim builds on"`
	Anchors     []AnchorInput `json:"anchors,omitempty" jsonschema:"code or resource locations this claim is about, each read from an observation that shows it"`
	Triples     []TripleInput `json:"triples,omitempty" jsonschema:"subject, predicate, object statements summarising the claim"`
}

// AnchorInput locates a claim in a sample. Which fields apply depends on kind.
type AnchorInput struct {
	Kind          string `json:"kind" jsonschema:"java, native or resource"`
	ObservationID string `json:"observation_id" jsonschema:"the observation this location was read from; the sample file the anchor names (the APK, or the raw DEX or ELF) must be one of its file inputs"`
	Origin        string `json:"origin" jsonschema:"app, third_party or unknown: whose code or resource this is"`
	APKSHA256     string `json:"apk_sha256,omitempty" jsonschema:"full SHA-256 of the APK passed to drakkar in the cited observation; resource: required; java: omit only for a raw DEX; native: omit only for a raw ELF"`
	DEX           string `json:"dex,omitempty" jsonschema:"java: name of the DEX entry in the APK, e.g. classes2.dex, or path of the raw DEX file"`
	DEXSHA256     string `json:"dex_sha256,omitempty" jsonschema:"java: full SHA-256 of that DEX entry, or of the raw DEX passed to drakkar"`
	Class         string `json:"class,omitempty" jsonschema:"java: the class descriptor as read in the DEX, e.g. Lcom/x/Y; - never a deobfuscated or renamed name"`
	Method        string `json:"method,omitempty" jsonschema:"java: the method name and descriptor as read in the DEX, e.g. a(Ljava/lang/String;)V"`
	Offset        *int64 `json:"offset,omitempty" jsonschema:"java, optional: bytecode offset inside the method"`
	ELF           string `json:"elf,omitempty" jsonschema:"native: path of the ELF inside the APK, or path of the raw ELF file"`
	ELFSHA256     string `json:"elf_sha256,omitempty" jsonschema:"native: full SHA-256 of the ELF, or of the raw ELF passed to drakkar"`
	Arch          string `json:"arch,omitempty" jsonschema:"native: the ELF architecture, e.g. arm64-v8a or aarch64"`
	Address       string `json:"address,omitempty" jsonschema:"native: hex virtual address as Drakkar reports it, load base 0, never rebased, e.g. 0x1a2b0"`
	Function      string `json:"function,omitempty" jsonschema:"native, optional: hex virtual address of the start of the enclosing function"`
	Entry         string `json:"entry,omitempty" jsonschema:"resource: path of the entry inside the APK"`
}

// Anchor is a stored anchor. HashesVerified is computed when it is read: the
// SHA-256 fields whose value is the hash of a file input of its observation.
type Anchor struct {
	ID        string `json:"id"`
	ClaimID   string `json:"claim_id"`
	CreatedAt string `json:"created_at"`
	AnchorInput
	HashesVerified []string `json:"hashes_verified"`
}

type TripleInput struct {
	Subject   string `json:"subject"`
	Predicate string `json:"predicate"`
	Object    string `json:"object"`
}

type Triple struct {
	ID        string `json:"id"`
	ClaimID   string `json:"claim_id"`
	CreatedAt string `json:"created_at"`
	TripleInput
}

// Claim is a stored assertion with what it cites and its status.
type Claim struct {
	ID          string   `json:"id"`
	SessionID   string   `json:"session_id"`
	CreatedAt   string   `json:"created_at"`
	Text        string   `json:"text"`
	Kind        string   `json:"kind"`
	Confidence  string   `json:"confidence,omitempty"`
	Supports    []string `json:"supports"`
	DerivesFrom []string `json:"derives_from"`
	Status      string   `json:"status"`
	RetractedBy string   `json:"retracted_by,omitempty"`
}

type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Type string `json:"type"`
}

type Graph struct {
	Observations []Observation `json:"observations"`
	Claims       []Claim       `json:"claims"`
	Edges        []Edge        `json:"edges"`
	Anchors      []Anchor      `json:"anchors"`
	Triples      []Triple      `json:"triples"`
}
