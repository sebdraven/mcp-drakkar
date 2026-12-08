// Package mcptools exposes Drakkar over MCP as one tool per mode.
//
// One tool per mode rather than a generic "run drakkar with these arguments" is
// the whole design. A generic tool cannot have a whitelist: an args array is a
// command line, and nothing would then separate --diff-ngram, which exists, from
// --diff-json, which does not. Here the flag that does not exist is not refused,
// it is inexpressible.
//
// The descriptions carry the caveats a model gets wrong otherwise: which measure
// a mode actually reports, what its metric does not mean, and where a default
// lives. Defaults are never restated in a description either — a number copied
// here would drift from Drakkar just as surely as one copied into the code.
package mcptools

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/sebdraven/mcp-drakkar/internal/service"
)

// backgroundSentence closes the description of every tool that takes background.
const backgroundSentence = " With background=true it runs as a job detached from the request and answers at once with a job_id: use it for anything that may outlast a minute, then poll drakkar_job_status."

// Instructions is handed to the client once, so that the envelope contract and
// the path rules are not repeated in forty-two descriptions.
const Instructions = `Drakkar is a static analysis engine for Android APKs and raw DEX files. Every tool here runs the drakkar binary found on PATH; this server never builds, installs or downloads it.

Paths are parameters, given per call, and must be absolute — a relative one would be resolved against a working directory nobody chose. There is nothing to configure and no directory to declare in advance.

Output goes where out_dir says. Three tools require it, drakkar_bundle, drakkar_dart_snapshot and drakkar_native_strings, and refuse a call without it. For every other tool, omitted, the server makes a fresh directory under the system temp directory and returns its path in report_path, so a report never lands somewhere unpredictable. Call drakkar_version to see which Drakkar is in use and where that fallback is.

Every tool answers with the same envelope:
  drakkar     which Drakkar, the exact argv, the exit code, the duration, whether it timed out, whether it was cancelled, and complete
  stderr      the whole of stderr verbatim, plus counts of Drakkar's [OK]/[FAIL]/[PANIC]/[AVERT] markers and the named failures
  result      the scalar head of the report: the measurement itself
  tails       one entry per unbounded array, each with total, returned, truncated and a preview
  rows        for the modes whose only output is TSV: the header as read, a declared preview, and the count of malformed lines
  report_path the complete report on disk
  notes       anything that changes how the numbers should be read

Read stderr and notes before the numbers. A non-zero exit code or a non-zero failure count means entries are missing from the counts, and a truncated tail means the array was longer than the preview.

drakkar.complete is true only when drakkar exited 0, did not time out, was not cancelled and its stdout was not cut. complete=false means partial output, whatever the files look like: a report list that is a prefix of the batch, a rows.json written from half a stdout. rows.json and lines.json carry the same complete flag.

Any call that may run past a minute — a bulk directory, drakkar_diff_matrix, drakkar_diff_dex, drakkar_diff_explain, drakkar_decompile, drakkar_dart_snapshot, drakkar_native_strings, drakkar_bundle, drakkar_scan, drakkar_native with disasm, drakkar_native_symex, drakkar_native_xrefs, drakkar_native_words, drakkar_native_vtables, drakkar_native_labels, drakkar_native_find, drakkar_native_vcalls, drakkar_native_slice, drakkar_native_async_graph, drakkar_native_fields, drakkar_callgraph, drakkar_dex_xrefs — should pass background=true with an out_dir: a client or bridge that gives up on a request cancels it, and drakkar with it. The call then answers at once with a job_id; drakkar_job_status gives the state and, once the job has ended, the envelope. At most DRAKKAR_MAX_JOBS jobs run at once. Every call that ran drakkar leaves envelope.json in its output directory, the whole envelope: the on-disk record of what the call gave, even when the answer never reached the client.

Flags with a Drakkar default are omitted unless you set them, so Drakkar decides. SHA-256 values are never truncated, here or anywhere in the output.

When Muninn, the reasoning record, is on (DRAKKAR_MUNINN_DB), call trace_session_start at the start of an analysis: every Drakkar call of this connection is then recorded by the server as an observation of that session, and its envelope carries the observation_id. Record each intermediate result with trace_claim, citing those observation_id values in supports, or earlier claim_id values in derives_from; withdraw a claim with trace_retract, never by restating it. Call trace_check before trace_session_close and before an export meant for another agent; trace_claim refuses a fact that derives from a hypothesis.

A session belongs to the server process, that is the MCP connection, that started it: several agents can trace in parallel on the same database, each in its own session, and nothing one does adds to or closes another's. A background job is recorded in the session it was started in, and in none if it was started without one. After a restart of the server, trace_session_resume makes an open session this connection's again; so does it for a session created before sessions had owners, which must be resumed to be written to.`

type registry struct{ svc *service.Service }

func Register(s *mcp.Server, svc *service.Service) {
	r := &registry{svc: svc}

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_version",
		Description: "Report which Drakkar is on the PATH, which Drakkar this server was written against, the timeouts in force, and where output lands when a call names no out_dir. " +
			"Call it first when something refuses, and call it to date a measurement: nothing else records which engine produced a number.",
	}, r.version)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_legend",
		Description: "Print Drakkar's own legend for a mode: the labels it emits and the rules it derives them by. " +
			"These texts are where a metric's limits are stated — that orphan means unreferenced from code and not unused, that the near-class threshold is a parameter of the tool and not a published empirical value — so read the legend before interpreting a number from the matching mode. " +
			"Topic native defines invalid_paths, invalid_paths_count and opaque_dead_code as drakkar_native reports them, and, with a Drakkar that has --native-symex, every field, status and expression form of drakkar_native_symex in its SYMEX section, and, with a Drakkar that has --native-xrefs, every field, kind and limit of drakkar_native_xrefs in its XREFS section, " +
			"and, with a Drakkar that has the mode, every field and limit of drakkar_native_words in its WORDS section, of drakkar_native_vtables in its VTABLES section and of drakkar_native_labels in its LABELS section, " +
			"and of drakkar_native_find in its FIND section, of drakkar_native_vcalls in its VCALLS section, of drakkar_native_slice in its SLICE section, of drakkar_native_async_graph in its ASYNC_GRAPH section and of drakkar_native_fields in its FIELDS section. " +
			"Topic dart_snapshot defines heuristic, the values of layout_source, the keys of rejected and the calibration outcomes as drakkar_dart_snapshot reports them; it needs Drakkar 0.5.0. " +
			"Topic native_strings defines boundary, encoding, every summary counter, xrefs, crates and the cryptographic constants as drakkar_native_strings reports them; it needs Drakkar 0.6.0. " +
			"Topic callgraph defines every field and limit of drakkar_callgraph: what an edge is, which calls the graph does not resolve, and what overloads_merged and frontier_remaining mean; it needs a Drakkar that has --callgraph, and the operand in argv is a placeholder. " +
			"Topic dex_xrefs defines every field, match kind and limit of drakkar_dex_xrefs; it needs a Drakkar that has --dex-xrefs. " +
			"Reads no sample.",
	}, r.legend)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_manifest",
		Description: "Inventory the AndroidManifest.xml: permissions, components, intent filters and the entry points derived from them. " +
			"Works on one APK or, with directory, over a whole batch, writing one report per sample. " +
			"Derived entry points are the ones declared in the manifest; components reached only at runtime are drakkar_dyn_entrypoints, not this." +
			backgroundSentence,
	}, r.manifest)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_cert",
		Description: "Inventory the signature: v1/v2/v3/v3.1 schemes and the X.509 certificates, with distinguished names, validity windows and fingerprints. " +
			"Works on one APK or over a batch. " +
			"A shared certificate ties two samples to the same signer; it says nothing on its own about shared code, which is what the diff tools measure." +
			backgroundSentence,
	}, r.cert)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_dating",
		Description: "Raw dating indicators: signature dates, build-chain floors (DEX format, schemes, compileSdk, library versions), archive timestamps, date literals in the code, API targets. " +
			"No date is ever estimated and no single figure is produced — these are the indicators, and reconciling them is the reader's job. " +
			"Read drakkar_legend with topic dating before drawing a timeline from them." +
			backgroundSentence,
	}, r.dating)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_native",
		Description: "Static analysis of every ELF in an APK, found by content (lib/, assets/, res/raw/, elsewhere), or of one raw ELF (.so) passed directly and recognised by its magic: sections, entropy, needed libraries, classified imports and strings, Java_* exports, JNINativeMethod tables rebuilt through relative relocations, and the binding of DEX native methods to them (static, registered, registered_ambiguous, declared_unbound, native_unclaimed). " +
			"native_dex, APKs or raw DEX files, supplies native methods to bind: it is what binds a raw ELF, and with an APK it adds a decrypted payload DEX to the APK's own; natives from every source are merged before binding, and the head's dex_available and dex_sources say what was read. " +
			"No execution, and no disassembly unless asked: with disasm=true, it also disassembles every JNI-bound function, JNI_OnLoad and init_array constructors (pure static disassembly, no execution) and decodes JNIEnv calls (FindClass, GetMethodID, RegisterNatives…), PLT imports called and referenced strings; full instructions stay in report.json. " +
			"Use it for the Java↔native boundary; drakkar_native_arch only reads ELF headers under lib/. " +
			"The head is the summary; elfs, binding (sorted by status, then java, cut at max_rows) and errors are tails, and sections, imports and strings stay in report_path. " +
			"With disasm, disasm_functions (one row per function, cut at max_rows), upcalls and registered_by_code are tails too, and the head gains disasm_functions_total, disasm_truncated, jni_calls_resolved and jni_calls_unresolved. " +
			"Each disasm_functions row carries invalid_paths, how many invalid paths that function has (the objects themselves stay in report_path), and each elfs row carries invalid_paths_count, null without disasm or from a drakkar older than 0.2.3. " +
			"With disasm, listing (<elf|*>@<hex address> or <elf|*>@<hex start>-<hex end>, end excluded) returns readable assembly inline: the listings tail, one entry per listing, with address, bytes, mnemonic, operands and a per-instruction comment, cut at max_rows instructions and flagged truncated per listing; a listing that cannot be produced is reported in errors. " +
			"listing_only, with listing, returns the listings alone: disasm_functions, binding, upcalls and registered_by_code come back with no item, their exact totals and truncated when not empty, max_rows then caps only the instructions of each listing, and the whole report stays in report_path; the command sent to drakkar is the same. " +
			"drakkar_legend with topic=native defines invalid_paths, invalid_paths_count and the opaque_dead_code anomaly. " +
			"It extracts nothing: drakkar_extract_libs remains the tool for getting the files themselves. One APK or one raw ELF at a time." +
			backgroundSentence,
	}, r.native)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_native_symex",
		Description: "Static symbolic propagation, with no execution and no solver, through one AArch64 function of an ELF in an APK or of one raw ELF: path by path, where the value read or written at each watched instruction comes from, the calls met on the way and, on request, the bytes of the symbolic memory a register points to. " +
			"function is <elf|*>@<hex address>; watch lists the instructions to observe, and Drakkar refuses a run without one; peek (<watch>:<register>+<offset>:<length>) reads memory just before a watch; entry, depth, max_insns, max_paths, fragment_max, callee_forks, refine, follow and undirected tune the exploration, each omitted unless set so that Drakkar's default applies. " +
			"The head is one summary per symex entry (elf, fn_start, fn_end, bound, entry, directed, budgets, paths_explored, paths_cut, budget_hit, callees_abandoned, callees_incomplete, forks_dropped, rounds, and the counts of watches, calls and indirect_branches); the watches tail has every watch with its results sorted by paths descending and cut at max_rows per watch, expression texts and trees whole; calls, sorted by paths descending, and indirect_branches are tails cut at max_rows; errors comes back as is. " +
			"Results are what the propagation saw on the paths it explored, not every value possible at run time: budget_hit, paths_cut, callees_abandoned and callees_incomplete say where coverage is partial, the flags are never evaluated so both sides of every branch are explored, and two different bases are assumed not to overlap. " +
			"A refusal from Drakkar, an unknown option or an invalid argument, comes back verbatim in errors and in the notes. drakkar_legend with topic native defines every field in its SYMEX section." +
			backgroundSentence,
	}, r.nativeSymex)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_native_xrefs",
		Description: "Static cross-references, with no execution, to one or more addresses of an AArch64 ELF in an APK or of one raw ELF: the function holding each address, the instructions branching to it (a function's callers), the instructions forming or accessing its address, and the data words holding it (method tables). " +
			"addresses lists 1 to 64 hex addresses; elf names the ELF, or * (the default) takes every AArch64 ELF with an allocated section holding the address; max caps each list per address in Drakkar, omitted unless set so that Drakkar's default applies. " +
			"The head is one summary per entry, one per ELF and address (elf, target, section, function as is, and code_refs, addr_refs and data_refs each with total and truncated); the code_refs, addr_refs and data_refs tails hold the items of every entry in the report's order, each with the elf and target of its entry, cut at max_rows; errors comes back as is; a note gives the exact total of every list Drakkar cut. " +
			"No reference is not a proof of absence: an indirect branch, a computed address, an ADRP and its ADD far apart, a jump table, or encrypted or generated code escape the search. " +
			"A refusal from Drakkar, an unknown option or an invalid argument, comes back verbatim in errors and in the notes. drakkar_legend with topic native defines every field in its XREFS section." +
			backgroundSentence,
	}, r.nativeXrefs)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_native_words",
		Description: "Read 8-byte words at addresses of an AArch64 ELF in an APK or of one raw ELF, with no execution, relative relocations applied, and what each word designates: code (with the function holding it and whether it is that function's start), data (with its section and a preview of the text there), a plain integer, or nothing (no bytes in the file); plus, per range, whether its first three words have the shape of a Rust vtable header (vtable_like, with size and align). " +
			"ranges lists 1 to 64 <hex address>:<count> items, count from 1 to 512 words; elf names the ELF, or * (the default) takes every AArch64 ELF with an allocated section holding the start of the range. " +
			"The head is one summary per range (elf, start, count, vtable_like, and size and align when present); the words tail holds the words of every range in the report's order, each with the elf and start of its range, cut at max_rows; errors comes back as is. " +
			"vtable_like is a hint, not a proof: any three words can have that shape, and drakkar_native_vtables is the tool that lists the tables. Only relative relocations are applied: a word relocated by R_AARCH64_ABS64 or a packed APS2 format keeps its file value. " +
			"A refusal from Drakkar, an unknown option or an invalid argument, comes back verbatim in errors and in the notes. drakkar_legend with topic native defines every field in its WORDS section." +
			backgroundSentence,
	}, r.nativeWords)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_native_vtables",
		Description: "List the Rust method tables (vtables) of an AArch64 ELF in an APK or of one raw ELF, found by their shape with no execution, and filter them: the tables holding a given function and at which offset (fn), the tables with a method at an offset (slot), the tables of a size (size), the table at an address (at); with refs, the instructions and data words carrying each table's address, that is who builds it. " +
			"elf names the ELF, or * (the default) takes every AArch64 ELF; fn and at list 1 to 64 hex addresses; slot and size are 0x hex or decimal; max caps the tables per ELF in Drakkar; each filter left out adds no option, so Drakkar's default applies. " +
			"The head is one summary per ELF (elf, tables_total, tables_matched, truncated); the tables tail holds every table whole (vaddr, section, drop, size, align, methods_count, methods, and matched, addr_refs and data_refs when present), each with its elf, cut at max_rows; errors comes back as is; a note gives the exact totals and recalls the filters when Drakkar cut the list, and another says when no table matched. " +
			"The mode returns candidates: a function in a table does not prove that a given indirect call targets it, and detection is structural — a block of data with that shape is rendered as a table, a table without method, or relocated other than by a relative relocation, is not found, and two adjacent tables can be merged. " +
			"A refusal from Drakkar, an unknown option or an invalid argument, comes back verbatim in errors and in the notes. drakkar_legend with topic native defines every field in its VTABLES section." +
			backgroundSentence,
	}, r.nativeVtables)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_native_labels",
		Description: "For each function of an AArch64 ELF in an APK or of one raw ELF, with no execution, the strings it references and a readable label, in this order: a function name (label_kind fn_name: the identifier after a leading \"] \", or a lowercase bracketed tag holding \"_\"), else a log tag (log_tag), else a .rs source path (source_path), else none: the inverse index of drakkar_native_strings xrefs, per function instead of per string. Use it to name the functions of a stripped Rust binary, and to find the functions referencing a text (match). " +
			"elf names the ELF, or * (the default) takes every AArch64 ELF; fn lists 1 to 64 hex addresses, keeping the functions that contain one; match lists substrings, case ignored; max caps the functions per ELF and strings_max the strings per function in Drakkar; fragment_fanout sets the callers above which a fragment's strings are shared; each one left out adds no option, so Drakkar's default applies. " +
			"The head is one entry per ELF with every ELF-level counter of the report as is (functions_total, functions_matched, truncated and any other); the functions tail holds every function whole, every field as Drakkar writes it, each with its elf, cut at max_rows; errors comes back as is; a note gives the exact totals and recalls the filters when Drakkar cut the list, and another says when no function matched. " +
			"The label is a reading aid, not a proven name. A string attached through a small fragment (via_fragment) belongs to one of the fragment's callers, not necessarily to all of them; when the fragment has more than fragment_fanout callers, the string is shared: it stays in strings but serves neither the label nor match, and a function whose strings are all shared is rendered only when fn asks for it. A function whose strings escape the scan (computed address, ADRP and ADD far apart) does not appear. " +
			"A refusal from Drakkar, an unknown option or an invalid argument, comes back verbatim in errors and in the notes. drakkar_legend with topic native defines every field in its LABELS section." +
			backgroundSentence,
	}, r.nativeLabels)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_native_find",
		Description: "Over the whole code of an AArch64 ELF in an APK or of one raw ELF, with no execution, the instructions that read (load) or write (store) a structure field at a given offset from a base register, ldr and str families and pairs included, or form its address (addr: add or sub of an immediate): per-function counts by offset, to find the functions that copy a field from one structure to another. " +
			"offsets is required, 1 to 16 hex offsets, a leading - allowed; elf names the ELF, or * (the default) takes every AArch64 ELF; access keeps a subset of load, store, addr; size keeps widths among 1, 2, 4, 8, 16; base is any, sp or nosp, Drakkar leaving sp out by default; in lists 1 to 64 hex addresses, keeping the functions containing one; max caps the matches per ELF in Drakkar; each one left out adds no option, so Drakkar's default applies. " +
			"The head is one entry per ELF with every ELF-level field of the report as is (elf, matches_total, functions_total, truncated and any other); the functions tail holds every function whole with its counts, a list Drakkar never caps, and the matches tail every match whole, each with its elf, both cut at max_rows; errors comes back as is; a note gives the exact totals and recalls the filters when Drakkar cut the matches, and another says when an ELF has no match. " +
			"An offset names a field only within one given structure, so the result is a list of candidates; an access through a pointer computed first shows as addr; an access inside an outlined fragment is reported in the fragment, not in its callers; an offset held in a register, or a copy through memcpy, escapes the mode; the limits of the code walk apply. " +
			"A refusal from Drakkar, an unknown option or an invalid argument, comes back verbatim in errors and in the notes. drakkar_legend with topic native defines every field in its FIND section." +
			backgroundSentence,
	}, r.nativeFind)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_native_vcalls",
		Description: "Over the whole code of an AArch64 ELF in an APK or of one raw ELF, with no execution, the indirect calls through a slot: Drakkar pairs an 8-byte load at a requested offset with the blr or br that jumps through the loaded register, including when the jump sits in an outlined fragment reached by bl, call_addr being then the caller's bl and jump_addr the fragment's br; per-function counts by slot, and per match where the table pointer (table_src) and the object (self_src) were read, when Drakkar saw it. " +
			"slots is required, 1 to 16 hex offsets, a leading - allowed; elf names the ELF, or * (the default) takes every AArch64 ELF; in lists 1 to 64 hex addresses, keeping the functions containing one; max caps the matches per ELF in Drakkar; fragment_fanout sets the callers above which a jump inside a fragment is shared; each one left out adds no option, so Drakkar's default applies. " +
			"The head is one entry per ELF with every ELF-level field of the report as is (elf, matches_total, functions_total, truncated and any other); the functions tail holds every function whole with its counts, and the matches tail every match whole (call_addr, jump_addr, mnemonic, target_reg, slot, load_addr, via_fragment, load_in_fragment, shared, fragment_callers, table_src, self_src), each with its elf, both cut at max_rows; errors comes back as is; a note gives the exact totals and recalls the filters when Drakkar cut the matches, and another says when an ELF has no match. " +
			"The matches are candidates: an offset alone does not name a table, as every table with a method at that offset shares it, and the register state is lost at joins, so a load and a jump on either side of a join are not paired and no match is not proof that no call goes through the slot. " +
			"Needs a Drakkar later than 0.11.0; an older one refuses the option with a message that comes back as is in errors and in the notes. drakkar_legend with topic native defines every field in its VCALLS section." +
			backgroundSentence,
	}, r.nativeVcalls)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_native_slice",
		Description: "Where a value comes from, with no execution: from a register or a memory zone read just before an instruction of one AArch64 function, Drakkar walks the data flow graph backwards on every path at once, without enumerating paths, until a fixed point, and lists the sources: arg (a register at entry), init_mem (memory at entry), const, global (a formed address), call (a call that may write the value), indirect_call, unknown; each with the part of the requested location it covers (bytes), a witness chain of defining instructions and, when its path assumed a stack reload equal to a spill, aliases (the sorted reload addresses): such a source holds only if the reloaded register does hold what was spilled; when its path went through a write to a declared task state, state_stores (the sorted addresses of those writes): such a source holds only if an earlier call of the function executed these writes. " +
			"function, <elf path|*>@<hex address>, and at, 1 to 16 queries <hex address>:<location> where location is a register (x8, sp) or <register>+<offset>:<length> (x0+0x5a9:1), are required; depth sets the levels of called functions followed, outlined fragments being always walked through; follow lists call addresses followed whatever the depth; max_steps bounds the fixed point and max_sources the sources per query in Drakkar; each one left out adds no option, so Drakkar's default applies. " +
			"state, 1 to 4 registers among x0..x7, declares that the memory each one points to at function entry persists from one call of the function to the next, as the state of an async task whose poll stores a value and returns: a zone based on one of them that reaches the entry keeps its init_mem source and is also sought from just after each write of the function, or of an outlined fragment it calls, that covers it, at most 2 such hops per path; left out, no option is added. state needs a Drakkar later than 0.12.0: an older one refuses the option, and its message comes back verbatim in errors and in the notes. " +
			"The head is one entry per function with elf, fn_start, fn_end, bound and its queries without their sources (at, location, complete, steps, sources_total, sources_truncated, state, the declared registers, empty without the option, and sources_state, the number of sources carrying state_stores, when Drakkar renders it); the sources tail holds every source whole, chain included, with the elf and fn_start of its function and the at and location of its query as query_at and query_location, cut at max_rows; errors comes back as is; a note names each query with complete false, a partial result, each query without source, and each query with sources resting on aliases or cut at alias_depth, or carrying state_stores, with their count; another note names each unknown source with reason state_depth. " +
			"Every path of the flow graph is covered, impossible ones included: sources may be too many, never too few within the model and the budget, and complete says whether the budget cut. Different memory bases are assumed disjoint, except that an 8-byte register reloaded from a stack slot of the function where an 8-byte register was spilled, the spill reaching the reload, may hold the spilled value: a possibility that adds sources and never removes one. Only the function's own stack is tracked, so a write through a pointer computed otherwise (a heap structure, a task's state not declared in state) is not seen, nor a spill made in an outlined fragment, in a called function or narrower than 8 bytes. A write made by a called function that is not followed comes out as a call source, not as a value. An unresolved indirect jump cuts the walk on that path, with an unknown source; an unknown source with reason alias_depth marks a step not taken because it would have assumed more than 2 reloads on the path, and carries the aliases already assumed; an unknown source with reason state_depth marks a third state hop not taken, and carries the state_stores already taken. " +
			"With a Drakkar later than 0.12.0, even without state, a br whose jump table resolves is followed and is no longer an indirect_branch source. Outside the model even with state: a value put in the state by the function that creates the task, before the first call, still comes out as init_mem, and a memcpy into the state is not followed. " +
			"A refusal from Drakkar, an unknown option or an invalid argument, comes back verbatim in errors and in the notes. drakkar_legend with topic native defines every field in its SLICE section." +
			backgroundSentence,
	}, r.nativeSlice)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_native_async_graph",
		Description: "A graph of the functions of an AArch64 ELF, with no execution, whose edges carry their proof: call when F holds a bl or b to the start of G, makes when F forms the address of a Rust method table of which G is a method or the destructor — an async task or a closure passed as a trait object is such a table, so the graph crosses indirect calls. Use it to see how one gets from function A to function B. A fragment is a bounded function of at most 64 bytes, neither the destructor nor a method of a detected table, that another function calls by bl or b: an edge leaving it is raised to each of its callers (via_fragment). A small function that is a table entry, or that nothing calls directly, keeps its edges under its own start, without via_fragment, so a small trait method wrapping a task keeps its makes edge. Data words holding a table's address come apart in stores. " +
			"At least one query is required: from (1 to 64 hex addresses: descendants of the functions containing them), to (ancestors), path (pairs <hex a>:<hex b>: shortest paths, at most 16 per pair); elf names the ELF, or * (the default) takes every AArch64 ELF; depth bounds from and to and the path length; max caps the nodes per query in Drakkar; kinds keeps a subset of call, makes; each one left out adds no option, so Drakkar's default applies. " +
			"The head is one entry per ELF (elf, tables_total and any other ELF-level field) with its queries reduced to kind, requested, resolved, nodes_total, edges_total, truncated and paths_total for path; the nodes, edges, paths and stores tails hold every item whole, each with its elf and the index of its query (query), a path coming as edges, each tail cut at max_rows; errors comes back as is; a note gives the exact totals when Drakkar cut a query, and another names a path query without path. " +
			"makes says that F creates an object of which G is a method, not that G is called, nor when. A table passed through a structure field or an argument escapes the graph: only its creation is seen, so an absent path is not proof. The limits of table detection and of reference search apply. A path is a possible path, not an executed one. " +
			"A refusal from Drakkar, an unknown option or an invalid argument, comes back verbatim in errors and in the notes. drakkar_legend with topic native defines every field in its ASYNC_GRAPH section." +
			backgroundSentence,
	}, r.nativeAsyncGraph)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_native_fields",
		Description: "Per function of an AArch64 ELF, with no execution, the field names a deserializer generated by serde or prost references, often several times in the same function: the functions referencing many of them are the structures the binary reads from JSON or protobuf. A candidate name is a string of 2 to 64 characters with proven bounds (rust_fatptr or rust_code) shaped like an identifier; a name referenced in an outlined fragment goes to each caller (via_fragment); struct_names lists the referenced strings shaped like a type name; callers lists the direct calls to the function. The mode does not say where a field is stored: sites gives the instructions to start drakkar_native_slice or drakkar_native_symex from. " +
			"elf names the ELF, or * (the default) takes every AArch64 ELF; fn lists 1 to 64 hex addresses, keeping the functions containing one, candidates or not; name lists exact names, case sensitive; min sets the distinct names of a candidate deserializer; fragment_fanout the callers above which a fragment's name is neither counted nor rendered; max caps the functions per ELF in Drakkar; each one left out adds no option, so Drakkar's default applies. " +
			"The head is one entry per ELF with every ELF-level field of the report as is (elf, functions_total, functions_matched, truncated and any other); the functions tail holds every function whole, fields, sites, struct_names and callers included, each with its elf, cut at max_rows; errors comes back as is; a note gives the exact totals and recalls the filters when Drakkar cut the list, and another says when no function matched. " +
			"A referenced identifier is not necessarily a field: a column name, a configuration key or an enum variant has the same shape. A function that reads its names through a data table rather than through addresses formed in code escapes the mode. The mode says neither where a field is stored nor its type. The limits of string references and of fragment attachment apply. " +
			"A refusal from Drakkar, an unknown option or an invalid argument, comes back verbatim in errors and in the notes. drakkar_legend with topic native defines every field in its FIELDS section." +
			backgroundSentence,
	}, r.nativeFields)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_native_arch",
		Description: "Audit the native libraries' architecture: ABI, word size and machine type of each .so, read from the ELF headers in memory. " +
			"Covers lib/ only; a packer hiding a .so elsewhere in the archive shows up through drakkar_assets or drakkar_extract_libs. " +
			"Text output, one APK at a time.",
	}, r.nativeArch)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_dart_snapshot",
		Description: "Read the Dart AOT snapshot blobs of a Flutter APK's lib/*/libapp.so, or of one raw ELF recognised by its magic: where each blob is, its header, its split into a serialized part and a data image, a heuristic enumeration of the data image's strings and, with calibrate witnesses, a layout calibration. " +
			"The string entries never come back inline: they are in report_path, and each section's strings counters (entries_total, entries_returned, truncated) describe them. " +
			"out_dir is required and Drakkar 0.5.0 is needed; drakkar_legend with topic dart_snapshot defines every field, heuristic, layout_source, the rejected keys and the calibration outcomes." +
			backgroundSentence,
	}, r.dartSnapshot)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_native_strings",
		Description: "Extract the strings of every ELF in an APK, an XAPK (base and ABI splits) or one raw ELF recognised by its magic, each with its address, section, encoding and how its boundary was found, plus cryptographic constants recognised by content. " +
			"patterns keeps only the strings containing one of them (case-insensitive substring); summary counts, crates, c_libraries and crypto_constants always cover every string. With xrefs, each string and constant carries the instructions that form its address and the function holding them; with crates, the Rust crates named by source paths and the banners of statically linked C libraries. " +
			"The answer: per ELF in the elfs tail, elf, split, elf_sha256 (whole), machine and Drakkar's summary as is, with crates, c_libraries and crypto_constants whole; a strings tail cut at max_rows, whose total is the number of strings in the report and returned the number shown; elfs_not_selected and errors as is; every [AVERT] and [FAIL] line of stderr as a note. The whole report is out_dir/<sha256 of the input>.native_strings.json, in report_path, and never comes back inline. " +
			"boundary: nul — text ending on a NUL byte, only its end is proven; rust_fatptr — a relocated Rust &str {ptr, len} pair found in the data, start and end proven; rust_code — an address formed in AArch64 code paired with an immediate length, proven but open to false positives such as a memcpy's source and size; heuristic — text with no proven bound, typically a block of concatenated &str, or a piece cut at an address the code forms. " +
			"An empty xrefs is not evidence that a string is unused: indirectly computed addresses, an ADRP and its ADD far apart, encrypted or runtime-generated code and reads from another library all escape the scan. " +
			"With Drakkar 0.6.1, a format_arrays tail, cut at max_rows apart from strings, lists each array of contiguous {ptr, len} pairs: the pieces of a Rust format string, or a table of &str. " +
			"An array's references are carried onto its pieces only up to limits.max_propagated_array pairs (propagated); an entry of an array not propagated can have an empty xrefs while its table is referenced: read format_arrays. " +
			"rust_code and xrefs exist only for AArch64 (64-bit little-endian): for any other machine summary.code_scan is null, no string is rust_code and xrefs stay empty. " +
			"Use drakkar_strings for the DEX string pool, where Java and Kotlin literals live, and drakkar_native for ELF structure, JNI binding and the disassembly of JNI functions. " +
			"out_dir is required and Drakkar 0.6.0 is needed; an older one refuses the flag with a message that comes back as is. drakkar_legend with topic native_strings defines every field." +
			backgroundSentence,
	}, r.nativeStrings)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_strings",
		Description: "Read the DEX string pool, whole or filtered by case-insensitive substring. Accepts an APK or a raw DEX, one sample or a whole directory. " +
			"This is the literal pool, so it holds what instructions never write: the value of a static final String lives here and nowhere else. " +
			"stderr reports how many strings were read against how many the header declared, and how many were unreadable — a gap there means a damaged DEX, not an absence of strings." +
			backgroundSentence,
	}, r.strings)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_disasm",
		Description: "Disassemble the classes whose Dalvik descriptor matches a pattern, with indexed operands resolved to plain strings, types, methods and fields. " +
			"This is the complement to drakkar_diff_dex, which is blind to operands. It is not a decompiler: no control flow is reconstructed and no types are inferred. " +
			"The output opens with one line `; dex <name> <sha256>` per DEX read: the entry name, for example classes2.dex, and its whole SHA-256. Each class header ends with `[<dex>]`, the DEX that class was read from. " +
			"Each method line carries the name and the full DEX descriptor, for example a(Ljava/lang/String;)V: that is the method field of a Muninn java anchor, the class header gives its class, and the `; dex` line named by `[<dex>]` gives its dex and dex_sha256. " +
			"Text output, one sample at a time, meant to be read and diffed as it stands." +
			backgroundSentence,
	}, r.disasm)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_decompile",
		Description: "Decompile to Java the classes whose Dalvik descriptor matches a pattern — the same case-insensitive substring selection as drakkar_disasm, every class when no pattern is given. Accepts an APK or a raw DEX recognised by content. " +
			"The Java comes from dex-decompiler, a young decompiler: when a line matters, check it against drakkar_disasm, which shows the bytecode with operands resolved. " +
			"A class headed `// repli méthode par méthode` is one where decompile_class failed: what follows is the per-method rendering, without fields, imports or inner classes, and stderr counts them. " +
			"The whole Java is written to decompiled.java; only max_chars of it come back inline. Needs Drakkar 0.2.0." +
			backgroundSentence,
	}, r.decompile)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_bundle",
		Description: "Write the bundle of one APK or raw DEX to out_dir/<sha256 of the input>/: manifest, signature, dating, rule matches, string pool and static values, dynamic entry points, and every class disassembled and decompiled, libraries included, one set of files per class id. " +
			"The answer is bundle.json whole, the count and a preview of errors.json, and the classes of index.json counted by origin, decompile_status and class_java; read the classes themselves with drakkar_bundle_index, then drakkar_bundle_class. " +
			"out_dir is required, and an existing bundle of the same input is refused unless overwrite is set. Like drakkar_scan it loads the MITRE catalogue, so a first call after a cache miss reaches the network. A part that fails is null in its file and recorded in errors.json rather than stopping the bundle. " +
			"bundle.json carries schema_version (the version of the bundle's structure, raised on any incompatible change), input_size (the input's size in bytes) and rules_hash (the whole SHA-256 of the rule set and MITRE catalogue behind rules.json, null when rules.json is null); a Drakkar older than 0.3.0 writes none of the three. " +
			"With archive, Drakkar also writes out_dir/<sha256>.bundle.zip: the whole bundle directory, every entry under <sha256>/, byte-identical for identical directory content. That .bundle.zip is the file to upload to an import service. The answer then gains archive_path, archive_size (bytes) and archive_sha256 (whole), as Drakkar reports them; overwrite also replaces an existing archive, or deletes it when archive is not set; without overwrite an existing one is refused. " +
			"drakkar_legend with topic bundle defines every file and field. Needs Drakkar 0.2.0; archive needs Drakkar 0.3.0, and an older one refuses the flag with a message that comes back as is." +
			backgroundSentence,
	}, r.bundle)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_bundle_index",
		Description: "List the classes of a bundle written by drakkar_bundle, from its index.json, filtered by origin, decompile_status, class_java, package prefix and whether a rule cites the class directly. Runs no analysis. " +
			"This is how to choose what to read next with drakkar_bundle_class. Prioritise with rules_direct: a rule's evidence names the class's descriptor, or the class owns the immediate caller of the API in an evidence path. " +
			"rules_path does not prioritise: a path starts at an entry point or a rule's pivot, so it cites every class traversed on the way. " +
			"origin app is over-inclusive — a library missing from Drakkar's exclusion list, or renamed by ProGuard, counts as app.",
	}, r.bundleIndex)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_bundle_class",
		Description: "Read one class of a bundle written by drakkar_bundle, by id or by exact descriptor, without running an analysis: its index.json entry, then classes/<id>.class.java (the whole class, absent when decompile_class failed), classes/<id>.java (method by method, the file java_lines points into), classes/<id>.dasm (the bytecode, in drakkar_disasm's format) and classes/<id>.json (one record per method: status, fallback markers, line spans). " +
			"Each part is cut at max_chars and names its full file; the errors.json entries for the class come with it. " +
			"Read the Java as an aid from a young decompiler and the .dasm as the reference.",
	}, r.bundleClass)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_dyn_entrypoints",
		Description: "Find the component classes reached other than by a manifest declaration: registerReceiver, startActivity, startService, bindService, new Intent(ctx, X.class), setClass, setComponent, Class.forName. " +
			"Accepts an APK or a raw DEX recognised by content, which is what lets you pass the unpacked DEX of a packed sample. " +
			"Unresolved call sites are reported alongside the resolved ones, with the reason they could not be resolved: they are not failures, they are the part the measure does not reach." +
			backgroundSentence,
	}, r.dynEntrypoints)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_reflection_inputs",
		Description: "Classify where the NAME of each reflection target comes from: const, decrypt-const, runtime, param, indirect, unknown, over Method.invoke, Class.forName, getMethod and getDeclaredMethod. " +
			"The decrypt-const to runtime ratio is what says whether a replayable deobfuscation pass is worth building. " +
			"Every category is reported even at zero, so counts stay comparable between samples." +
			backgroundSentence,
	}, r.reflectionInputs)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_api_surface",
		Description: "Read the network protocol the sample DECLARES: the HTTP verb and route template of each Retrofit method, the names its @Path, @Query, @Body, @Header, @Field and @Part parameters bind to, and the wire key of each Gson @SerializedName field. " +
			"This reads annotations and no instruction at all, so it sees what no bytecode sweep reaches — on a Retrofit client the routes exist only here — and misses what is built at runtime, which is drakkar_strings' half of the job. " +
			"An empty answer means not Retrofit, or Retrofit repackaged under another package name; it never means the sample has no HTTP routes. Weigh other_annotations against annotations_seen in the head to tell those two apart." +
			backgroundSentence,
	}, r.apiSurface)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_orphan_audit",
		Description: "Partition the methods unreachable from the entry points into weakly connected components and flag those containing System.loadLibrary. " +
			"Root saturation is measured in four stages — manifest, then dynamic, then UI handlers, then clinit — and only what survives the last stage is the interpretable residue. " +
			"Without a manifest the roots are heuristic, which the report states as roots_mode: a heuristic measure is not comparable with a manifest one." +
			backgroundSentence,
	}, r.orphanAudit)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_probe_api",
		Description: "Ask whether one precise API is a node of the call graph and whether it is reachable from the roots, with the paths as evidence. " +
			"Takes a substring of class->name, for example System;->loadLibrary. " +
			"Use it to check a single hypothesis; use drakkar_orphan_audit for the shape of the whole graph." +
			backgroundSentence,
	}, r.probeAPI)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_callgraph",
		Description: "Slice the DEX call graph around one method: its callers and callees up to depth, each edge with the bytecode offset of its call site, and the paths that reach the method from the roots. " +
			"class and method take the same values as the class and method fields of a Muninn java anchor (class Lcom/x/Y;, method a(Ljava/lang/String;)V, or the name alone), so a claim anchored on a method can cite this call's observation_id as the evidence of its call graph. " +
			"depth, direction (callers, callees or both) and max_nodes are omitted unless set, so that Drakkar's default applies. " +
			"The head is mode, input, query, target whole (target.nodes and target.defined_descriptors included), roots without its paths, counts, truncated and frontier_remaining; nodes, edges and roots.paths are tails cut at max_rows, with exact totals. " +
			"Each node, in nodes and in target.nodes, carries dex and dex_sha256 (the DEX entry it was read from and that entry's whole SHA-256), shadowed_in when other DEX also define its class, and descriptor_form: full when descriptor is the complete DEX descriptor, shorty when it is not; the descriptor is full whenever it is unambiguous, and edge signatures are the node signatures. " +
			"A node defined in the DEX therefore gives a java anchor directly: class, method as name plus descriptor when descriptor_form is full, dex and dex_sha256. A shorty descriptor is not an anchor descriptor: read the method line of that class with drakkar_disasm. " +
			"Limits, as Drakkar's legend states them: the overloads of a name are always merged into one node (overloads_merged is always true), so giving the descriptor does not separate them, and target.defined_descriptors lists the overloads actually defined in the DEX; virtual dispatch, reflection and calls through native code are not followed, so a missing edge is not a proof that the call never happens. " +
			"Read drakkar_legend with topic callgraph before interpreting the slice. A refusal from Drakkar comes back verbatim in the notes." +
			backgroundSentence,
	}, r.callgraph)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_dex_xrefs",
		Description: "The bytecode sites, with no execution, that reference a method or a string in an APK or raw DEX: for a method target, the invoke-* instructions calling it, and with hierarchy also the calls dispatched to it through its class hierarchy, virtual and interface dispatch included; for a string target, the instructions referencing a string that contains the substring. " +
			"methods lists method targets Lcom/x/Y;->name or Lcom/x/Y;->name(desc)ret, strings lists substrings, and at least one target is required; each target goes as its own option, attached with =, so a substring starting with - is never read as an option; hierarchy and max (refs per target, capped in Drakkar) are omitted unless set, so that Drakkar's default applies. " +
			"The head is input, dexes whole (dex, dex_sha256), classes_skipped, methods_undecoded, and targets reduced to kind, target, refs_total and truncated; the refs tail holds every ref whole (dex, dex_sha256, class, method, offset, opcode, match, referenced, value), each with the target it belongs to, cut at max_rows; errors comes back as is; a note gives the exact total of each target Drakkar cut, and another names each target without ref. " +
			"class, method, dex and dex_sha256 of a ref are those of a Muninn java anchor on the method holding the reference, so a claim anchored there can cite this call's observation_id. A match named via_* is a candidate: it holds only if that dispatch does reach the target at run time. Reflection, invoke-custom and calls from native code escape the mode, so no ref is not proof that a method or a string is unused. " +
			"A refusal from Drakkar, an unknown option or an invalid argument, comes back verbatim in errors and in the notes. Read drakkar_legend with topic dex_xrefs before interpreting the refs." +
			backgroundSentence,
	}, r.dexXrefs)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_diff_dex",
		Description: "Compare two DEX or APK by opcode fingerprint, to answer whether they come from the same source tree despite package renaming and ProGuard: only the mnemonic sequence of each method is kept. " +
			"It is blind to operands by construction, so two builds differing only in a C2 endpoint look identical here — pair it with drakkar_diff_explain and drakkar_diff_strings. " +
			"Classes paired by fingerprint alone with different names are real renamings, but that bucket is also where POJOs with identical fingerprints can be mismatched: a high count there without an expected renaming deserves suspicion." +
			backgroundSentence,
	}, r.diffDex)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_diff_explain",
		Description: "Compare the resolved operands of methods that share an opcode fingerprint, index by index, and categorise each divergence: string, method target, type, real field, renamed field. " +
			"This closes drakkar_diff_dex's blind spot. Between two separately obfuscated batches, pass normalize or every operand diverges on the namespace alone and the output is noise. " +
			"Static field values are compared by name and counted, but unpaired ones are never reported as divergences, because a field-name remapping would produce them in bulk." +
			backgroundSentence,
	}, r.diffExplain)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_diff_strings",
		Description: "Compare the string pools of two DEX or APK, with the divergences classified by nature. " +
			"Indispensable next to drakkar_diff_explain: a static final String is not written by any instruction — its value lives in encoded_static_values — so instruction diffs are blind to it, C2 endpoints included. The pool holds everything. " +
			"literals_only masks the structural noise of the DEX format; normalize with brand=BRAND keeps only what differs beyond the name.",
	}, r.diffStrings)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_diff_matrix",
		Description: "Score every pair in a directory of APKs or DEX against every other, then group by single linkage. Each sample is parsed once and the comparisons run on in-memory sets, which is what makes all-against-all tractable over a corpus. " +
			"Both metrics are always computed; metric selects which one drives the matrix and the grouping — opcodes for same engine, strings for same constants. " +
			"The result is n-squared: the pairs come back as a declared preview of the ranking, and the whole matrix stays on disk. Samples that could not be read are named in failed rather than being quietly absent." +
			backgroundSentence,
	}, r.diffMatrix)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_resources",
		Description: "Read resources.arsc: resolve names or identifiers, dump the table, join DEX constants to the resource entries they really designate (xref), or list the resources no DEX constant references (orphans). " +
			"orphans means unreferenced FROM THE CODE, never unused: a resource cited by a layout, a style, a theme or the manifest appears here and is perfectly used. " +
			"xref reports one row per usage with its origin and consumer, and its end-of-pass summary is what lets you bound the false positive rate." +
			backgroundSentence,
	}, r.resources)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_assets",
		Description: "Inventory, fingerprint or extract the assets/ entries: path, sizes, declared method, whole SHA-256, type sniffed from the leading bytes rather than the extension, and entropy. " +
			"Falls back to a tolerant reader when the zip crate refuses the archive, which is what keeps tampered APKs from coming back with no assets at all. " +
			"Filter by hash to pivot on a known payload; the fingerprint is only emitted when it covers every asset, and says why when it does not. An asset that is itself a ZIP, APK or DEX is typed and written as-is, never unpacked recursively." +
			backgroundSentence,
	}, r.assets)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_list_entries",
		Description: "List every entry path in the archive. Nothing is extracted and nothing is written. " +
			"This is how you find what to pass to drakkar_extract_entry, and it is the tool for looking around a packed APK by hand.",
	}, r.listEntries)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_extract_entry",
		Description: "Extract the archive entries matching a pattern into this call's report directory: an exact path, a glob, or a substring, case-insensitive. " +
			"Only the requested entries are read — the archive is never unpacked whole. The SHA-256 reported is that of the decompressed content, and the type is sniffed from the bytes. " +
			"For an embedded plugin APK under res/raw, or a packer payload under assets/.",
	}, r.extractEntry)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_extract_libs",
		Description: "Extract every native ELF .so from the archive into this call's report directory, including the ones outside lib/ where packers put them. " +
			"Use it when drakkar_native_arch, which reads lib/ only, reports fewer libraries than the sample seems to carry.",
	}, r.extractLibs)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_scan",
		Description: "Run the rule engine and return the MITRE ATT&CK for Mobile detections. One APK, raw DEX or archive without AndroidManifest.xml, or a whole directory with one report per sample. " +
			"Unlike every other tool here but drakkar_bundle, this one loads the MITRE catalogue, so a first call after a cache miss reaches the network; refresh forces that download. " +
			"It is the heaviest mode: the inventory and measurement tools answer most questions without building the call graph." +
			backgroundSentence,
	}, r.scan)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_job_status",
		Description: "Report a background job by job_id, from this server's registry, or by out_dir, from the job.json and envelope.json written there, which also works after a restart of the server. " +
			"Gives the state (running, done, failed, cancelled), the elapsed time and, once the job has ended, the envelope the original tool built, cut by that call's max_rows. " +
			"done means drakkar ran to an end, not that the run was whole: read envelope.drakkar.complete. A job.json still at running that no server holds any more is reported as orphaned: its output is partial and nothing will finish it. " +
			"When Muninn, the reasoning record, recorded the job, the envelope from the registry carries its observation_id; the one read back from out_dir does not.",
	}, r.jobStatus)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_job_cancel",
		Description: "Cancel a running background job by job_id: its context is cancelled, which kills drakkar, and the answer waits a bounded time for the job to end as cancelled. " +
			"envelope.json is still written, with drakkar.cancelled=true and complete=false, so what the job had produced stays readable and is never mistaken for a whole run. " +
			"Only the server process that started a job can cancel it.",
	}, r.jobCancel)

	mcp.AddTool(s, &mcp.Tool{
		Name: "drakkar_job_list",
		Description: "List the background jobs this server process knows of, oldest first, with state, tool, out_dir, argv and timestamps, plus how many are running against DRAKKAR_MAX_JOBS. " +
			"No envelope: drakkar_job_status gives that for one job. Jobs from an earlier server process are not listed; their job.json in out_dir is.",
	}, r.jobList)

	registerTrace(s, svc)
}

// run sends every call that invokes drakkar through Service.Do, which writes
// envelope.json and detaches the call when background is set.
func (r *registry) run(ctx context.Context, c service.Call, fn func(context.Context) (*service.Envelope, error)) (*mcp.CallToolResult, *service.Envelope, error) {
	env, err := r.svc.Do(ctx, c, fn)
	return nil, env, err
}

func (r *registry) version(ctx context.Context, _ *mcp.CallToolRequest, in service.VersionInput) (*mcp.CallToolResult, *service.Envelope, error) {
	env, err := r.svc.Version(ctx, in)
	return nil, env, err
}

func (r *registry) legend(ctx context.Context, _ *mcp.CallToolRequest, in service.LegendInput) (*mcp.CallToolResult, *service.Envelope, error) {
	env, err := r.svc.Legend(ctx, in)
	return nil, env, err
}

func (r *registry) manifest(ctx context.Context, _ *mcp.CallToolRequest, in service.InventoryInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_manifest", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.Manifest(ctx, in)
	})
}

func (r *registry) cert(ctx context.Context, _ *mcp.CallToolRequest, in service.InventoryInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_cert", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.Cert(ctx, in)
	})
}

func (r *registry) dating(ctx context.Context, _ *mcp.CallToolRequest, in service.InventoryInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_dating", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.Dating(ctx, in)
	})
}

func (r *registry) native(ctx context.Context, _ *mcp.CallToolRequest, in service.NativeInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_native", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.Native(ctx, in)
	})
}

func (r *registry) nativeSymex(ctx context.Context, _ *mcp.CallToolRequest, in service.NativeSymexInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_native_symex", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.NativeSymex(ctx, in)
	})
}

func (r *registry) nativeXrefs(ctx context.Context, _ *mcp.CallToolRequest, in service.NativeXrefsInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_native_xrefs", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.NativeXrefs(ctx, in)
	})
}

func (r *registry) nativeWords(ctx context.Context, _ *mcp.CallToolRequest, in service.NativeWordsInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_native_words", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.NativeWords(ctx, in)
	})
}

func (r *registry) nativeVtables(ctx context.Context, _ *mcp.CallToolRequest, in service.NativeVtablesInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_native_vtables", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.NativeVtables(ctx, in)
	})
}

func (r *registry) nativeLabels(ctx context.Context, _ *mcp.CallToolRequest, in service.NativeLabelsInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_native_labels", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.NativeLabels(ctx, in)
	})
}

func (r *registry) nativeFind(ctx context.Context, _ *mcp.CallToolRequest, in service.NativeFindInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_native_find", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.NativeFind(ctx, in)
	})
}

func (r *registry) nativeVcalls(ctx context.Context, _ *mcp.CallToolRequest, in service.NativeVcallsInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_native_vcalls", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.NativeVcalls(ctx, in)
	})
}

func (r *registry) nativeSlice(ctx context.Context, _ *mcp.CallToolRequest, in service.NativeSliceInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_native_slice", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.NativeSlice(ctx, in)
	})
}

func (r *registry) nativeAsyncGraph(ctx context.Context, _ *mcp.CallToolRequest, in service.NativeAsyncGraphInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_native_async_graph", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.NativeAsyncGraph(ctx, in)
	})
}

func (r *registry) nativeFields(ctx context.Context, _ *mcp.CallToolRequest, in service.NativeFieldsInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_native_fields", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.NativeFields(ctx, in)
	})
}

func (r *registry) nativeArch(ctx context.Context, _ *mcp.CallToolRequest, in service.NativeArchInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_native_arch"}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.NativeArch(ctx, in)
	})
}

func (r *registry) dartSnapshot(ctx context.Context, _ *mcp.CallToolRequest, in service.DartSnapshotInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_dart_snapshot", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.DartSnapshot(ctx, in)
	})
}

func (r *registry) nativeStrings(ctx context.Context, _ *mcp.CallToolRequest, in service.NativeStringsInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_native_strings", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.NativeStrings(ctx, in)
	})
}

func (r *registry) strings(ctx context.Context, _ *mcp.CallToolRequest, in service.StringsInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_strings", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.Strings(ctx, in)
	})
}

func (r *registry) disasm(ctx context.Context, _ *mcp.CallToolRequest, in service.DisasmInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_disasm", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.Disasm(ctx, in)
	})
}

func (r *registry) decompile(ctx context.Context, _ *mcp.CallToolRequest, in service.DecompileInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_decompile", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.Decompile(ctx, in)
	})
}

func (r *registry) bundle(ctx context.Context, _ *mcp.CallToolRequest, in service.BundleInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_bundle", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.Bundle(ctx, in)
	})
}

func (r *registry) bundleIndex(ctx context.Context, _ *mcp.CallToolRequest, in service.BundleIndexInput) (*mcp.CallToolResult, *service.Envelope, error) {
	env, err := r.svc.BundleIndex(ctx, in)
	return nil, env, err
}

func (r *registry) bundleClass(ctx context.Context, _ *mcp.CallToolRequest, in service.BundleClassInput) (*mcp.CallToolResult, *service.Envelope, error) {
	env, err := r.svc.BundleClass(ctx, in)
	return nil, env, err
}

func (r *registry) dynEntrypoints(ctx context.Context, _ *mcp.CallToolRequest, in service.DynEntrypointsInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_dyn_entrypoints", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.DynEntrypoints(ctx, in)
	})
}

func (r *registry) reflectionInputs(ctx context.Context, _ *mcp.CallToolRequest, in service.ReflectionInputsInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_reflection_inputs", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.ReflectionInputs(ctx, in)
	})
}

func (r *registry) apiSurface(ctx context.Context, _ *mcp.CallToolRequest, in service.APISurfaceInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_api_surface", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.APISurface(ctx, in)
	})
}

func (r *registry) orphanAudit(ctx context.Context, _ *mcp.CallToolRequest, in service.OrphanAuditInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_orphan_audit", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.OrphanAudit(ctx, in)
	})
}

func (r *registry) probeAPI(ctx context.Context, _ *mcp.CallToolRequest, in service.ProbeInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_probe_api", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.Probe(ctx, in)
	})
}

func (r *registry) callgraph(ctx context.Context, _ *mcp.CallToolRequest, in service.CallgraphInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_callgraph", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.Callgraph(ctx, in)
	})
}

func (r *registry) dexXrefs(ctx context.Context, _ *mcp.CallToolRequest, in service.DexXrefsInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_dex_xrefs", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.DexXrefs(ctx, in)
	})
}

func (r *registry) diffDex(ctx context.Context, _ *mcp.CallToolRequest, in service.DiffDexInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_diff_dex", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.DiffDex(ctx, in)
	})
}

func (r *registry) diffExplain(ctx context.Context, _ *mcp.CallToolRequest, in service.DiffExplainInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_diff_explain", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.DiffExplain(ctx, in)
	})
}

func (r *registry) diffStrings(ctx context.Context, _ *mcp.CallToolRequest, in service.DiffStringsInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_diff_strings"}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.DiffStrings(ctx, in)
	})
}

func (r *registry) diffMatrix(ctx context.Context, _ *mcp.CallToolRequest, in service.DiffMatrixInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_diff_matrix", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.DiffMatrix(ctx, in)
	})
}

func (r *registry) resources(ctx context.Context, _ *mcp.CallToolRequest, in service.ResourcesInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_resources", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.Resources(ctx, in)
	})
}

func (r *registry) assets(ctx context.Context, _ *mcp.CallToolRequest, in service.AssetsInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_assets", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.Assets(ctx, in)
	})
}

func (r *registry) listEntries(ctx context.Context, _ *mcp.CallToolRequest, in service.ListEntriesInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_list_entries"}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.ListEntries(ctx, in)
	})
}

func (r *registry) extractEntry(ctx context.Context, _ *mcp.CallToolRequest, in service.ExtractEntryInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_extract_entry"}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.ExtractEntry(ctx, in)
	})
}

func (r *registry) extractLibs(ctx context.Context, _ *mcp.CallToolRequest, in service.ExtractLibsInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_extract_libs"}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.ExtractLibs(ctx, in)
	})
}

func (r *registry) scan(ctx context.Context, _ *mcp.CallToolRequest, in service.ScanInput) (*mcp.CallToolResult, *service.Envelope, error) {
	return r.run(ctx, service.Call{Tool: "drakkar_scan", Background: in.Background, OutDir: in.OutDir}, func(ctx context.Context) (*service.Envelope, error) {
		return r.svc.Scan(ctx, in)
	})
}

func (r *registry) jobStatus(ctx context.Context, _ *mcp.CallToolRequest, in service.JobStatusInput) (*mcp.CallToolResult, *service.JobView, error) {
	st, err := r.svc.JobStatus(ctx, in)
	return nil, st, err
}

func (r *registry) jobCancel(ctx context.Context, _ *mcp.CallToolRequest, in service.JobCancelInput) (*mcp.CallToolResult, *service.JobView, error) {
	st, err := r.svc.JobCancel(ctx, in)
	return nil, st, err
}

func (r *registry) jobList(ctx context.Context, _ *mcp.CallToolRequest, in service.JobListInput) (*mcp.CallToolResult, *service.JobRegistry, error) {
	list, err := r.svc.JobList(ctx, in)
	return nil, list, err
}
