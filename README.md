# mcp-drakkar

An MCP server exposing [Drakkar](https://github.com/sebdraven/drakkar), a static
analysis engine for Android APKs, raw DEX files and native ELF libraries, as one
tool per analysis mode: 38 tools, every parameter typed, every answer in the same
envelope.

It exists to remove three specific failure modes of running those measurements by
hand and pasting the output into a conversation:

1. **Paths with spaces, badly escaped.** The corpus lives under directories named
   `pCloud Drive` and `These`. `exec.Command` takes a `[]string`; there is no
   shell, so there is nothing to escape.
2. **Invented flags.** `--diff-json` was once proposed and does not exist. Here
   every parameter is typed and maps to an entry in a whitelist built from
   Drakkar's own clap struct: a flag that does not exist is not refused, it is
   inexpressible.
3. **`awk` over TSV columns.** Some modes have no JSON at all, so the TSV is not a
   rendering choice there — it is the only output. The parsing moves out of the
   conversation and into tested Go, once, with the header read rather than
   assumed.

## Contents

- [Install](#install)
- [Configuration](#configuration)
- [Tools](#tools)
- [The answer](#the-answer)
- [Background jobs](#background-jobs)
- [Reading a sample through its bundle](#reading-a-sample-through-its-bundle)
- [Java call graph around a method](#java-call-graph-around-a-method)
- [Bytecode references to a method or a string](#bytecode-references-to-a-method-or-a-string)
- [Native code](#native-code)
- [Muninn, the reasoning record](#muninn-the-reasoning-record)
- [Design rules](#design-rules)
- [What is deliberately not exposed](#what-is-deliberately-not-exposed)
- [Layout and tests](#layout-and-tests)
- [Releases](#releases), [CI](#ci), [Git hooks](#git-hooks)

## Install

Each [release](https://github.com/sebdraven/mcp-drakkar/releases) carries one
bare binary per target — `mcp-drakkar-darwin-arm64`, `mcp-drakkar-linux-amd64`,
`mcp-drakkar-linux-arm64` — with nothing to unpack, each next to a
`checksums-<target>.txt` holding its whole SHA-256. The same release carries
`drakkar-muninn-<target>`, the read-only viewer of
[Muninn, the reasoning record](#muninn-the-reasoning-record), hashed in the
same checksums file. Put `mcp-drakkar` anywhere and declare it to the MCP
client:

```json
{
  "mcpServers": {
    "drakkar": {
      "command": "mcp-drakkar"
    }
  }
}
```

`drakkar` must be on the `PATH`. **This server never builds, installs or
downloads it.** If it is absent, the server logs it on stderr at startup,
`drakkar_version` says so, and every tool that runs Drakkar refuses with the same
message.

The binary answers for itself, since nothing travels alongside it:

```
$ mcp-drakkar -version
mcp-drakkar 0.23.0
commit:         <the full commit, injected at link time>
target:         darwin/arm64
go:             go1.27.1
drakkar tested: 0.13.0 (official darwin/arm64 release, sha256 1289454b0a6e52e1f4a44b559b764b16cb1bff1a724c1fe41fb9be81c1e1b11d; commit 68582f9478fe76eafe008a76e27c3e282be82969)
```

`drakkar tested` identifies the exact Drakkar binary used for compatibility
validation. The current surface is checked against the official macOS ARM64
release of Drakkar 0.13.0, including all whitelisted flags, stack-reload aliases,
persistent state writes and the state-hop depth limit in native slices, and
the refined fragment rules in async graphs. Its release
checksums and build provenance identify commit
`68582f9478fe76eafe008a76e27c3e282be82969` and SHA-256
`1289454b0a6e52e1f4a44b559b764b16cb1bff1a724c1fe41fb9be81c1e1b11d`.
The upstream changes through 0.13.0 were reviewed, including persistent state,
jump-table resolution, DEX references and
native indirect calls through table slots; the real checks cover their flags,
not all their output contracts. DEX references and native indirect calls are
tested separately with fixtures; jump-table traversal is not covered by these
real compatibility checks.
The real callgraph check covers a missing target in a generated empty DEX,
not non-empty graph traversal. These checks do not validate DEX decompilation,
fidelity reporting or all APK analysis modes.
The older version requirements mentioned below describe when individual modes
first became available, not the current validation target.

## Configuration

There is nothing to declare in advance. Paths are tool parameters, given per
call, the way they are in a shell, and they must be **absolute** — a relative
path would be resolved against the child's working directory, which is the
call's output directory and not your shell.

Output goes wherever the call's `out_dir` says. Three tools require it,
`drakkar_bundle`, `drakkar_dart_snapshot` and `drakkar_native_strings`, and
refuse a call without it; so does every call with `background`. For every other
call, omitted, the server makes a fresh directory under the system temp
directory and returns its path in `report_path`. That fallback exists for one
reason: Drakkar's own `--out` defaults to `./reports` *relative to the working
directory*, which for a server started by an MCP client is arbitrary. The server
never lets that default apply — it substitutes an absolute directory and says
where it is.

Optional environment variables:

| Variable | Default | |
|---|---|---|
| `DRAKKAR_TIMEOUT_FAST` | `2m` | the quick modes: inventories, archive listings, `drakkar_native_arch`, `drakkar_native` without `disasm` |
| `DRAKKAR_TIMEOUT_DIFF` | `10m` | the heavier ones: the pairwise diffs, `drakkar_decompile`, `drakkar_scan`, `drakkar_dart_snapshot`, `drakkar_native` with `disasm` and every other native mode |
| `DRAKKAR_TIMEOUT_MATRIX` | `1h` | `drakkar_diff_matrix` |
| `DRAKKAR_TIMEOUT_BULK` | `1h` | a whole `directory`, and `drakkar_bundle` |
| `DRAKKAR_MAX_JOBS` | `2` | background jobs running at once |
| `DRAKKAR_MUNINN_DB` | unset | absolute path of the SQLite file of [Muninn, the reasoning record](#muninn-the-reasoning-record); unset, Muninn is off |

Timeouts are Go durations (`90s`, `45m`); a call can override its own with
`timeout_seconds`, and `drakkar_version` shows the ones in force. An unreadable
or non-positive value falls back to the default.

## Tools

One tool per mode, not a generic "run drakkar with these arguments". A generic
tool cannot have a whitelist: an args array *is* a command line, and nothing would
then separate `--diff-ngram`, which exists, from `--diff-json`, which does not.

Most tools that analyse an APK also take `directory` to process a whole batch,
one report per sample. Every tool description carries its own caveats; this
table is the map.

**Server and legends**

| Tool | What it answers |
|---|---|
| `drakkar_version` | which Drakkar is in use, which one this server was written against, the timeouts, and where output lands by default — call it first when something refuses |
| `drakkar_legend` | Drakkar's own legend for a mode, where a metric's limits are stated: topics `manifest`, `cert`, `dating`, `assets`, `entries`, `resources`, `api_surface`, `diff_dex`, `diff_strings`, `diff_explain`, `diff_matrix`, `disasm`, `decompile`, `bundle`, `native`, `dart_snapshot`, `native_strings`, `callgraph`, `dex_xrefs`; reads no sample |

**Manifest, signature, dating**

| Tool | What it answers |
|---|---|
| `drakkar_manifest` | permissions, components, intent filters, derived entry points |
| `drakkar_cert` | signature schemes v1/v2/v3/v3.1 and the X.509 certificates |
| `drakkar_dating` | raw dating indicators — no date is ever estimated |

**DEX code**

| Tool | What it answers |
|---|---|
| `drakkar_strings` | the DEX string pool, whole or filtered |
| `drakkar_disasm` | selected classes disassembled with operands resolved |
| `drakkar_decompile` | selected classes decompiled to Java by dex-decompiler, to check against `drakkar_disasm`; Drakkar 0.2.0 |
| `drakkar_dyn_entrypoints` | components reached other than by a manifest declaration |
| `drakkar_reflection_inputs` | where the name of each reflection target comes from |
| `drakkar_api_surface` | the protocol the sample declares: Retrofit verbs and routes, `@Path`/`@Query` names, Gson `@SerializedName` keys |
| `drakkar_orphan_audit` | methods unreachable from the roots, in islands, over four root stages |
| `drakkar_probe_api` | is this one API a graph node, and is it reachable, with paths |
| `drakkar_callgraph` | callers and callees of one method, with call-site offsets and paths from the roots, addressed like a Muninn java anchor — [details](#java-call-graph-around-a-method) |
| `drakkar_dex_xrefs` | the bytecode sites referencing a method, virtual and interface dispatch included with `hierarchy`, or a string, each named like a Muninn java anchor — a `via_*` match is a candidate — [details](#bytecode-references-to-a-method-or-a-string) |

**Bundle** — see [below](#reading-a-sample-through-its-bundle)

| Tool | What it answers |
|---|---|
| `drakkar_bundle` | everything Drakkar extracts from one sample, every class disassembled and decompiled, under `OUT/<sha256>/`; Drakkar 0.2.0 |
| `drakkar_bundle_index` | the classes of a bundle, filtered — the tool for choosing what to read |
| `drakkar_bundle_class` | one class of a bundle: whole-class Java, per-method Java, `.dasm`, per-method records |

**Comparison**

| Tool | What it answers |
|---|---|
| `drakkar_diff_dex` | same source tree? opcode fingerprints, blind to operands by design |
| `drakkar_diff_explain` | what actually differs in the operands of matched methods |
| `drakkar_diff_strings` | what differs in the string pools, where `static final` values live |
| `drakkar_diff_matrix` | all-against-all over a directory, plus single-linkage groups |

**Archive, resources, assets**

| Tool | What it answers |
|---|---|
| `drakkar_resources` | resolve, dump, cross-reference or find unreferenced resources |
| `drakkar_assets` | inventory, fingerprint or extract the `assets/` entries |
| `drakkar_list_entries` | every entry path in the archive; nothing extracted |
| `drakkar_extract_entry` | extract matching entries only — never the whole archive |
| `drakkar_extract_libs` | every native ELF, including the ones outside `lib/` |

**Native code** — see [below](#native-code)

| Tool | What it answers |
|---|---|
| `drakkar_native` | every ELF found by content, its JNI exports and tables, the binding of DEX native methods to them and, with `disasm`, the static disassembly of the JNI functions and the instructions of chosen ones — [details](#binding-and-disassembling-native-code) |
| `drakkar_native_arch` | ABI, word size and machine of each `.so` under `lib/` |
| `drakkar_native_strings` | the strings of every ELF, with how each boundary was found, cryptographic constants and Rust format arrays; on request the code forming each address and the crates — [details](#extracting-native-strings) |
| `drakkar_native_symex` | the symbolic value at watched instructions of one AArch64 function, path by path — [details](#following-a-value-through-a-native-function) |
| `drakkar_native_xrefs` | what refers to an address: its function, the branches, the instructions forming it, the data words holding it — [details](#finding-what-refers-to-a-native-address) |
| `drakkar_native_words` | 8-byte words at addresses, relocations applied, and what each designates — [details](#reading-native-data-words) |
| `drakkar_native_vtables` | the Rust method tables, found by their shape — candidates, not proofs — [details](#listing-rust-method-tables) |
| `drakkar_native_labels` | per function, its strings and a readable label: its function name (`fn_name`), else its log tag (`log_tag`), else its source path (`source_path`) — a reading aid, not a proven name — [details](#labelling-native-functions-by-their-strings) |
| `drakkar_native_find` | the instructions that read, write or form the address of a structure field at given offsets, with per-function counts — candidates, as an offset names a field only in one structure — [details](#finding-who-touches-a-structure-field) |
| `drakkar_native_vcalls` | the indirect calls through a slot: an 8-byte load at given offsets paired with the `blr` or `br` using it, through outlined fragments too — candidates, as an offset alone names no table — [details](#pairing-indirect-calls-with-their-slot) |
| `drakkar_native_slice` | where a value comes from, walking one function backwards on every path at once: arguments, initial memory, constants, addresses, calls — sources may be too many, never too few within the budget — [details](#tracing-a-value-back-to-its-sources) |
| `drakkar_native_async_graph` | a graph of direct calls and Rust method-table creation, to go from one function to another across indirect calls — possible paths, not executed ones — [details](#crossing-indirect-calls-through-method-tables) |
| `drakkar_native_fields` | per function, the field names a serde or prost deserializer references, its type-shaped names and its callers — an identifier is not necessarily a field — [details](#listing-the-fields-a-deserializer-reads) |
| `drakkar_dart_snapshot` | the Dart AOT snapshot blobs of a Flutter app's `libapp.so` — [details](#reading-a-flutter-snapshot) |

**Rules**

| Tool | What it answers |
|---|---|
| `drakkar_scan` | the MITRE ATT&CK for Mobile detections from the rule engine |

**Background jobs** — see [below](#background-jobs)

| Tool | What it answers |
|---|---|
| `drakkar_job_status` | the state of a job and, once it has ended, its envelope; by `job_id`, or by `out_dir` after a restart |
| `drakkar_job_cancel` | cancel a running job, which kills drakkar |
| `drakkar_job_list` | the jobs this server process knows of, against `DRAKKAR_MAX_JOBS` |

Two tools cover several modes — `drakkar_resources` and `drakkar_assets` — and
only because Drakkar itself dispatches each as a single branch with a single
output shape. The selector is a closed enumeration, so the whitelist still holds.
The three inventories are *not* merged despite sharing a branch upstream: their
report shapes have no field in common, and each carries a different caveat that
belongs in its own description. A description covering three semantics warns
about none of them.

## The answer

Every tool that runs Drakkar returns the same envelope:

| Field | What it holds |
|---|---|
| `drakkar` | which Drakkar, the exact argv, the exit code, the duration, whether it timed out or was cancelled, and `complete` |
| `stderr` | the whole of stderr verbatim, counts of the `[OK]`/`[FAIL]`/`[PANIC]`/`[AVERT]` markers, and the named failures |
| `result` | the scalar head of the report: the measurement itself |
| `tails` | one entry per unbounded array, each with `total`, `returned`, `truncated` and a preview |
| `rows` | for TSV-only modes: the header as read, a declared preview, and the count of malformed lines |
| `report_path` | the complete report on disk |
| `notes` | anything that changes how the numbers should be read |
| `observation_id` | only when [Muninn, the reasoning record](#muninn-the-reasoning-record), recorded the call: the id a claim cites |

The split is the volume strategy, and it follows the shape of Drakkar's own
reports: a head of scalars — the Jaccard, the counters, the threshold actually
used — and tails of arrays that grow with the corpus. The head is the number you
read; the 299 classes of a `--diff-dex` are what you open afterwards, and only
sometimes. So the head comes back inline and verbatim, each array becomes a
declared preview of `max_rows` items (50 by default, 2000 at most), and the whole
report stays where Drakkar wrote it. Nothing is ever cut without `truncated`
saying so.

`groups` and `failed` stay inline for `drakkar_diff_matrix` against that rule:
they *are* the answer rather than the appendix, and a sample that could not be
read must not be quietly absent.

**Read `stderr` and `notes` before the numbers.** stderr is never discarded,
including on a zero exit code: a `2>/dev/null` on a sweep once hid failures and
made a counting gap read as a regression. The `[FAIL]`/`[PANIC]` counts are how
many entries are missing from the numbers above them, and they are reported as
such.

`drakkar.complete` is true only when Drakkar exited 0, did not time out, was not
cancelled and its stdout was not cut. `complete: false` means partial output,
whatever the files look like.

Every call that ran Drakkar also leaves `envelope.json` in its output directory:
the whole envelope, the on-disk record of what the call gave, even when the
answer never reached the client.

## Background jobs

A client or a bridge that gives up on a request cancels it, and Drakkar with it.
Any call that may run past a minute — a bulk `directory`, the diffs and the
matrix, `drakkar_decompile`, `drakkar_bundle`, `drakkar_scan`,
`drakkar_dart_snapshot`, `drakkar_native` with `disasm`, and every other native
mode but `drakkar_native_arch` — should therefore pass `"background": true` with
an `out_dir`:

```text
drakkar_native_xrefs {"apk": "/corpus/sample.apk", "out_dir": "/cases/2026-11/xrefs",
                      "addresses": ["1a00"], "background": true}
→ answers at once: a job_id, and a note that nothing has been measured yet

drakkar_job_status {"job_id": "<job_id>"}
→ state (running, done, failed, cancelled), elapsed time and, once ended, the envelope
```

The job writes `job.json` and, once it has ended, `envelope.json` in its
`out_dir`, so `drakkar_job_status` with `out_dir` instead of `job_id` still works
after a restart of the server. `done` means Drakkar ran to an end, not that the
run was whole: read `envelope.drakkar.complete`. A `job.json` still at `running`
that no server holds any more is reported as `orphaned`: its output is partial
and nothing will finish it.

`drakkar_job_cancel` kills Drakkar and still writes `envelope.json`, with
`cancelled: true` and `complete: false`; only the server process that started a
job can cancel it. At most `DRAKKAR_MAX_JOBS` jobs run at once, and a call past
that limit is refused with the way out.

### Reading a sample through its bundle

Every tool that runs Drakkar returns the same envelope:

| Field | What it holds |
|---|---|
| `drakkar` | which Drakkar, the exact argv, the exit code, the duration, whether it timed out or was cancelled, and `complete` |
| `stderr` | the whole of stderr verbatim, counts of the `[OK]`/`[FAIL]`/`[PANIC]`/`[AVERT]` markers, and the named failures |
| `result` | the scalar head of the report: the measurement itself |
| `tails` | one entry per unbounded array, each with `total`, `returned`, `truncated` and a preview |
| `rows` | for TSV-only modes: the header as read, a declared preview, and the count of malformed lines |
| `report_path` | the complete report on disk |
| `notes` | anything that changes how the numbers should be read |

The split is the volume strategy, and it follows the shape of Drakkar's own
reports: a head of scalars — the Jaccard, the counters, the threshold actually
used — and tails of arrays that grow with the corpus. The head is the number you
read; the 299 classes of a `--diff-dex` are what you open afterwards, and only
sometimes. So the head comes back inline and verbatim, each array becomes a
declared preview of `max_rows` items (50 by default, 2000 at most), and the whole
report stays where Drakkar wrote it. Nothing is ever cut without `truncated`
saying so.

`groups` and `failed` stay inline for `drakkar_diff_matrix` against that rule:
they *are* the answer rather than the appendix, and a sample that could not be
read must not be quietly absent.

**Read `stderr` and `notes` before the numbers.** stderr is never discarded,
including on a zero exit code: a `2>/dev/null` on a sweep once hid failures and
made a counting gap read as a regression. The `[FAIL]`/`[PANIC]` counts are how
many entries are missing from the numbers above them, and they are reported as
such.

`drakkar.complete` is true only when Drakkar exited 0, did not time out, was not
cancelled and its stdout was not cut. `complete: false` means partial output,
whatever the files look like.

Every call that ran Drakkar also leaves `envelope.json` in its output directory:
the whole envelope, the on-disk record of what the call gave, even when the
answer never reached the client.

## Background jobs

A client or a bridge that gives up on a request cancels it, and Drakkar with it.
Any call that may run past a minute — a bulk `directory`, the diffs and the
matrix, `drakkar_decompile`, `drakkar_bundle`, `drakkar_scan`,
`drakkar_dart_snapshot`, `drakkar_native` with `disasm`, and every other native
mode but `drakkar_native_arch` — should therefore pass `"background": true` with
an `out_dir`:

```text
drakkar_native_xrefs {"apk": "/corpus/sample.apk", "out_dir": "/cases/2026-11/xrefs",
                      "addresses": ["1a00"], "background": true}
→ answers at once: a job_id, and a note that nothing has been measured yet

drakkar_job_status {"job_id": "<job_id>"}
→ state (running, done, failed, cancelled), elapsed time and, once ended, the envelope
```

The job writes `job.json` and, once it has ended, `envelope.json` in its
`out_dir`, so `drakkar_job_status` with `out_dir` instead of `job_id` still works
after a restart of the server. `done` means Drakkar ran to an end, not that the
run was whole: read `envelope.drakkar.complete`. A `job.json` still at `running`
that no server holds any more is reported as `orphaned`: its output is partial
and nothing will finish it.

`drakkar_job_cancel` kills Drakkar and still writes `envelope.json`, with
`cancelled: true` and `complete: false`; only the server process that started a
job can cancel it. At most `DRAKKAR_MAX_JOBS` jobs run at once, and a call past
that limit is refused with the way out.

## Reading a sample through its bundle

`drakkar_decompile` and `drakkar_bundle` need Drakkar 0.2.0; against an older
one they refuse with a message saying so. `drakkar_bundle` requires `out_dir`:
the bundle is a deliverable, written to `OUT/<sha256 of the input>/`, never to a
temporary directory. The two readers run no analysis — they read that directory, and call
nothing but `drakkar --version`, to refuse alongside the others when the Drakkar
on `PATH` predates 0.2.0.

An agent that has to go through a sample does it in three steps:

```text
1. drakkar_bundle        {"input": "/corpus/sample.apk", "out_dir": "/cases/2026-10/bundles"}
   → result.bundle_dir = /cases/2026-10/bundles/<sha256>
     result.bundle, errors_total, per_origin, per_decompile_status, tails.errors

2. drakkar_bundle_index  {"bundle_dir": "/cases/2026-10/bundles/<sha256>",
                          "has_rules_direct": true, "origin": "app"}
   → tails.classes: the application classes a rule cites directly

3. drakkar_bundle_class  {"bundle_dir": "/cases/2026-10/bundles/<sha256>", "id": 42}
   → result.class, result.parts.{class_java, java, dasm, methods}, result.errors
```

Prioritise on `rules_direct`, never on `rules_path`: a rule's path starts at an
entry point or at a rule's pivot, so `rules_path` cites every class it traverses.
`origin: app` is over-inclusive — a library missing from Drakkar's exclusion
list, or renamed by ProGuard, counts as app. And the Java is read against the
`.dasm`: dex-decompiler is young, and a decompile status of `ok` does not
guarantee fidelity. `drakkar_legend` with topic `bundle` defines every file and
field.

To hand a bundle to an import service, pass `"archive": true` (Drakkar 0.3.0).
Drakkar then also writes `OUT/<sha256>.bundle.zip`, every entry under
`<sha256>/`, byte-identical for identical directory content, and the answer
gains `archive_path`, `archive_size` and `archive_sha256` as Drakkar reports
them — the hash whole, never recomputed here. That file is the one to upload.
With `overwrite`, an existing archive is replaced, or deleted when `archive` is
not set, so it never outlives the bundle it was made from. An older Drakkar
refuses the flag, and its message comes back as it is in `stderr`.

From 0.3.0, `bundle.json` also carries `schema_version` (the version of the
bundle's structure), `input_size` (bytes) and `rules_hash` (the whole SHA-256
of the rule set and MITRE catalogue behind `rules.json`, null when `rules.json`
is null). They come back unfiltered in `result.bundle`.

## Java call graph around a method

`drakkar_callgraph` runs `drakkar <path> --callgraph=<class>-><method>`: a
slice of the DEX call graph around one method — its callers and callees up to a
depth, each edge with the bytecode offset of its call site, and the paths that
reach the method from the roots. A Drakkar without the mode refuses the option,
and its message comes back verbatim in the notes.

```text
drakkar_callgraph {"path": "/corpus/sample.apk", "out_dir": "/cases/2026-11/callgraph",
                   "class": "Lcom/x/Y;", "method": "a(Ljava/lang/String;)V",
                   "direction": "callers", "depth": 3}
→ argv: /corpus/sample.apk --callgraph=Lcom/x/Y;->a(Ljava/lang/String;)V
        --callgraph-depth=3 --callgraph-direction=callers
        --format=json --json-out=/cases/2026-11/callgraph/report.json
  result: mode, input, query, target, roots (without paths), counts,
          truncated, frontier_remaining
  tails.nodes, tails.edges, tails.roots.paths
  report_path = /cases/2026-11/callgraph/report.json
```

| Parameter | |
|---|---|
| `path` | required, absolute: one APK or one raw DEX |
| `class` | required: the class descriptor as read in the DEX, `Lcom/x/Y;` |
| `method` | required: name and descriptor, `a(Ljava/lang/String;)V`, or the name alone |
| `depth` | `--callgraph-depth`: how many call levels to walk |
| `direction` | `--callgraph-direction`: `callers`, `callees` or `both` |
| `max_nodes` | `--callgraph-max-nodes`: the node cap past which Drakkar stops expanding |
| `out_dir`, `background`, `max_rows`, `timeout_seconds` | as for `drakkar_probe_api`, timeout class included; `max_rows` cuts `nodes`, `edges` and `roots.paths` each |

A parameter left out adds no option, so Drakkar's default applies. The server
checks the form only — `class` shaped `L…;`, `method` with no space and no
`->`, `depth` not negative, `max_nodes` at least 1 — and leaves every other
refusal to Drakkar.

**Muninn.** `class` and `method` take exactly the values of the `class` and
`method` fields of a Muninn `java` anchor. A claim anchored on a method can
therefore cite, in `supports`, the `observation_id` of the `drakkar_callgraph`
call made with that anchor's `class` and `method`: the observation that shows
the method's call graph. The anchor's outer hash is checked against the file
passed in `path`, as for any other observation.

Each node, in `nodes` and in `target.nodes`, carries `dex` and `dex_sha256` (the
DEX entry it was read from, and its whole SHA-256), `shadowed_in` when other DEX
also define its class, and `descriptor_form`: `full` when `descriptor` is the
complete DEX descriptor — whenever it is unambiguous — or `shorty`. Edge
signatures are the node signatures. A node defined in the DEX thus gives a java
anchor directly: `class`, `method` as name plus descriptor when
`descriptor_form` is `full`, `dex` and `dex_sha256`. A `shorty` descriptor is
not an anchor descriptor: `drakkar_disasm` gives the full one on its method
line, under a class header ending in `[<dex>]`, and its output opens with one
`; dex <name> <sha256>` line per DEX. Neither hash is ever guessed.

`target` comes back whole in the head, `target.nodes` and
`target.defined_descriptors` included. `overloads_merged` is always true:
Drakkar keys nodes on `class->name`, so every overload of a name is one node,
whose callers and callees are mixed in the slice, and giving the descriptor does
not separate them. `target.defined_descriptors` lists the overloads actually
defined in the DEX.

The notes say when the slice must be read with care: `target.found` false (the
method is not a node of the graph; a non-empty `target.defined_descriptors`
then means the method is defined but has no edge at all), `truncated` true (with
`frontier_remaining`, the nodes left unexplored; `max_nodes` raises the cap),
two or more `target.defined_descriptors` (the overloads mixed in one node),
`descriptor_matches` false (the descriptor given is not the one the node
carries, that of the method's first appearance in the graph — which does not
mean the overload is absent; `target.defined_descriptors` says whether it is
defined), a target node whose `descriptor_form` is `shorty` or whose class is
`shadowed_in` other DEX, `shorty` nodes among those returned, and a Drakkar
that predates the `dex` fields.

`drakkar_legend` with topic `callgraph` prints Drakkar's own definition of every
field and of the limits: overloads are merged, and virtual dispatch, reflection
and calls through native code are not followed. A missing edge is therefore
never a proof that the call does not happen. Read it before interpreting a slice.

## Bytecode references to a method or a string

`drakkar_dex_xrefs` runs `drakkar <path> --dex-xrefs` with one
`--dex-xrefs-method` per method target and one `--dex-xrefs-string` per
substring: the bytecode sites that reference a method — with `hierarchy`, the
calls dispatched to it through its class hierarchy, virtual and interface
dispatch included — or a string containing the substring. A Drakkar without the
mode refuses the option, and its message comes back verbatim in `errors` and in
the notes.

```text
drakkar_dex_xrefs {"path": "/corpus/sample.apk", "out_dir": "/cases/2026-11/xrefs",
                   "methods": ["Lcom/x/Api;->send(Ljava/lang/String;)V"],
                   "strings": ["http://", "-secret"], "hierarchy": true}
→ argv: /corpus/sample.apk --dex-xrefs
        --dex-xrefs-method=Lcom/x/Api;->send(Ljava/lang/String;)V
        --dex-xrefs-string=http:// --dex-xrefs-string=-secret
        --dex-xrefs-hierarchy
        --format=json --json-out=/cases/2026-11/xrefs/report.json
  result:      input, dexes (dex, dex_sha256), classes_skipped, methods_undecoded,
               targets[] (kind, target, refs_total, truncated)
  tails.refs:  every ref whole (dex, dex_sha256, class, method, offset, opcode,
               match, referenced, value), target
  tails.errors
  report_path = /cases/2026-11/xrefs/report.json
```

| Parameter | |
|---|---|
| `path` | required, absolute: one APK or one raw DEX |
| `methods` | `--dex-xrefs-method`, once per element: `Lcom/x/Y;->name` or `Lcom/x/Y;->name(desc)ret` |
| `strings` | `--dex-xrefs-string`, once per element: a substring; always passed attached with `=`, so one starting with `-` is never read as an option |
| `hierarchy` | `--dex-xrefs-hierarchy`: also match the calls dispatched to a method target through its class hierarchy |
| `max` | `--dex-xrefs-max`: refs Drakkar renders per target; `refs_total` stays exact |
| `out_dir`, `background`, `max_rows`, `timeout_seconds` | as for `drakkar_callgraph`, timeout class included; `max_rows` cuts the `refs` tail |

At least one target, in `methods` or `strings`, is required: without one the
server refuses before Drakkar runs. It also checks that a method target is
shaped `L…;->name`, with no space, that no substring is empty and that `max` is
not negative, and leaves every other refusal to Drakkar. A parameter left out
adds no option, so Drakkar's default applies.

The head carries `input`, `dexes` whole, `classes_skipped`, `methods_undecoded`
and each target without its `refs`; every ref goes whole to the `refs` tail,
with the `target` it belongs to, cut at `max_rows`. A note gives the exact
`refs_total` of each target Drakkar cut, and another names each target without
ref.

**Muninn.** `class`, `method`, `dex` and `dex_sha256` of a ref are those of a
Muninn `java` anchor on the method holding the reference, so a claim anchored
there can cite the `observation_id` of the call.

A match named `via_*` is a candidate: it holds only if that dispatch does reach
the target at run time. Reflection, `invoke-custom` and calls from native code
escape the mode, so no ref is never a proof that a method or a string is unused.
`drakkar_legend` with topic `dex_xrefs` prints Drakkar's own definition of every
field and of the limits.

## Native code

Fourteen tools read the native side of a sample, nothing executed. `drakkar_native`
is the entry point: it finds every ELF by content, binds the DEX native methods
to it, and gives the `elfs[].path` the other tools take as `elf`. From there:

- strings first, with `drakkar_native_strings`, or per function with
  `drakkar_native_labels`, to name the functions of a stripped binary, and
  `drakkar_native_fields`, to list the structures read from JSON or protobuf;
- what refers to an address, with `drakkar_native_xrefs`, and what a block of
  data holds, with `drakkar_native_words` and `drakkar_native_vtables`;
- who touches a structure field, with `drakkar_native_find`, which indirect
  calls go through a slot, with `drakkar_native_vcalls`, and how one gets
  from a function to another across indirect calls, with
  `drakkar_native_async_graph`;
- the instructions of a function, with `drakkar_native` `listing`, and where a
  value comes from, forwards path by path with `drakkar_native_symex` or
  backwards on all paths at once with `drakkar_native_slice`.

The ten modes that work on addresses of an AArch64 ELF — `drakkar_native_symex`,
`drakkar_native_xrefs`, `drakkar_native_words`, `drakkar_native_vtables`,
`drakkar_native_labels`, `drakkar_native_find`, `drakkar_native_vcalls`,
`drakkar_native_slice`, `drakkar_native_async_graph` and
`drakkar_native_fields` — share their
conventions. Each takes one APK or one raw
ELF recognised by its magic. The server checks the form of a parameter only — hex
addresses, list sizes, integers not negative — refuses before Drakkar runs when
it is wrong, and leaves every other refusal to Drakkar. A parameter left out adds
no option, so Drakkar's default applies. When Drakkar refuses a call and writes no
report, its message comes back verbatim in `errors` and in the notes; for
`drakkar_native_words`, `drakkar_native_vtables`, `drakkar_native_labels`,
`drakkar_native_find`, `drakkar_native_vcalls`, `drakkar_native_slice`,
`drakkar_native_async_graph` and `drakkar_native_fields`, a note also says whether that Drakkar lacks the mode
itself or only one of its options. A field absent from a report stays absent, and `drakkar_legend` with
topic `native` defines every field, in one section per mode.

### Binding and disassembling native code

`drakkar_native` runs `drakkar <apk> --native`: every ELF of the APK, found by
content (`lib/`, `assets/`, `res/raw/`, elsewhere), or one raw ELF recognised by
its magic; its JNI exports and the `JNINativeMethod` tables rebuilt through
relative relocations; and the binding of the DEX native methods to them
(`static`, `registered`, `registered_ambiguous`, `declared_unbound`,
`native_unclaimed`). With `disasm` it adds `--native-disasm`: the static
disassembly of every JNI-bound function, `JNI_OnLoad` and the `init_array`
constructors, with JNIEnv calls decoded, PLT imports called and strings
referenced. Nothing is executed and nothing is extracted; `drakkar_extract_libs`
is the tool for the files themselves.

```text
drakkar_native {"apk": "/corpus/sample.apk", "out_dir": "/cases/2026-11/native",
                "disasm": true, "disasm_depth": 2,
                "listing": ["lib/arm64-v8a/libfoo.so@0x1a00"]}
→ argv: /corpus/sample.apk --native --native-disasm --disasm-depth=2
        --native-listing=lib/arm64-v8a/libfoo.so@0x1a00
        --format=json --json-out=/cases/2026-11/native/report.json
  result: sha256, dex_available, dex_sources, the report's summary (elf_count,
          native_methods_declared, bound_static, bound_registered, ambiguous,
          unbound, unclaimed); with disasm, disasm_functions_total,
          disasm_truncated, jni_calls_resolved, jni_calls_unresolved
  tails.elfs: path, origin, sha256, machine, bits, elf_type, stripped, jni_onload,
              jni_registration, static_exports_count, registered_count,
              anomalies, invalid_paths_count
  tails.binding: the report's rows, sorted by status then java
  tails.disasm_functions: elf, elf_sha256, origin, address, disasm_status, truncated,
                          truncated_reason, invalid_paths, instructions_count,
                          calls_count, imports_called, jni_calls,
                          jni_calls_unresolved, string_refs, string_refs_total
  tails.upcalls, tails.registered_by_code: elf, class, name, signature
  tails.listings: elf, start, end, instructions[], instructions_total, truncated
  tails.errors
  report_path = /cases/2026-11/native/report.json
```

| Parameter | |
|---|---|
| `apk` | required, absolute: one APK, or one raw ELF |
| `native_dex` | `--native-dex`, repeatable: absolute paths of APKs or raw DEX files whose native methods are bound in addition to the APK's own; it is what binds a raw ELF, and with an APK it adds a decrypted payload DEX. The head's `dex_available` and `dex_sources` say what was read |
| `disasm` | `--native-disasm` |
| `disasm_depth` | with `disasm` only, `--disasm-depth`: how deep local calls are followed, 0 to 3 |
| `disasm_max_insns` | with `disasm` only, `--disasm-max-insns`: instruction budget per function, 1 to 20000, past which the function is marked truncated |
| `listing` | with `disasm` only, `--native-listing`, repeatable: `<elf path\|*>@<hex address>` for a function, `<elf path\|*>@<hex start>-<hex end>` for a range, end excluded; the elf path is `elfs[].path`, the file name for a raw ELF |
| `listing_only` | with `listing` only: return the listings alone, as described below; adds no option |
| `max_rows` | `binding` rows, `disasm_functions` rows and instructions per listing returned inline; with `listing_only`, instructions per listing only |
| `out_dir`, `background`, `timeout_seconds` | as for every tool; the timeout is the fast class (`DRAKKAR_TIMEOUT_FAST`), the diff class (`DRAKKAR_TIMEOUT_DIFF`) with `disasm` |

A parameter left out adds no option, so Drakkar's default applies. The server
refuses before Drakkar runs a disasm option without `disasm`, `listing_only`
without `listing` or without `disasm`, a bound out of range and a relative
`native_dex`.

The head is the report's summary. `elfs`, `upcalls`, `registered_by_code` and
`errors` come back whole; `binding` and `disasm_functions` are cut at
`max_rows`. A `disasm_functions` row keeps the counts and leaves the
instructions, the calls and the `invalid_paths` objects in `report.json`; its
`string_refs` stop at 20, with `string_refs_total`. `invalid_paths_count` is null
without `disasm` or from a Drakkar older than 0.2.3. When the report has errors,
a note recalls that a DEX that could not be read leaves its native methods out of
the binding. `drakkar_legend` with topic `native` defines `invalid_paths`,
`invalid_paths_count` and the `opaque_dead_code` anomaly.

**Reading one function.** Each `listing` comes back in the `listings` tail as
readable assembly — `address`, `bytes`, `mnemonic`, `operands` and a
per-instruction `comment` — cut at `max_rows` instructions, with
`instructions_total` and `truncated` per listing. A listing Drakkar cannot
produce is reported in `errors`. Without `listing_only`, the same `max_rows`
also cuts `binding` and `disasm_functions`: an 800-instruction function asks for
`max_rows` 800, and brings back up to 800 `disasm_functions` rows with it.

`listing_only` keeps the answer to the listings. The argv does not change and
Drakkar writes the same report; only the answer does. `disasm_functions`,
`binding`, `upcalls` and `registered_by_code` come back with no item, `returned`
at 0, their exact `total`, and `truncated` whenever that total is not 0; the
head, `elfs`, `errors` and `listings` are unchanged, and a note says what was
withheld. Everything is still in `report_path`.

```text
drakkar_native {"apk": "/corpus/sample.apk", "out_dir": "/cases/2026-11/native",
                "disasm": true, "listing": ["lib/arm64-v8a/libfoo.so@0x1a00"],
                "listing_only": true, "max_rows": 800}
→ argv: /corpus/sample.apk --native --native-disasm
        --native-listing=lib/arm64-v8a/libfoo.so@0x1a00
        --format=json --json-out=/cases/2026-11/native/report.json
  tails.listings: the function, up to 800 instructions
  tails.disasm_functions, binding, upcalls, registered_by_code: total only
```

### Extracting native strings

`drakkar_native_strings` (Drakkar 0.6.0) runs `drakkar <input> --native-strings`:
the strings of every ELF in an APK, an XAPK (base and ABI splits) or a raw ELF,
each with its address, section, encoding and how its boundary was found, plus the
cryptographic constants recognised by content.

```text
drakkar_native_strings {"input": "/corpus/sample.apk", "out_dir": "/cases/2026-11/strings",
                        "patterns": ["http", "-key"], "xrefs": true, "crates": true}
→ argv: /corpus/sample.apk --native-strings=http --native-strings=-key --xrefs --crates
        --format=json --json-out=/cases/2026-11/strings/<sha256>.native_strings.json
  tails.elfs: elf, split, elf_sha256, machine, Drakkar's summary as is,
              crates, c_libraries, crypto_constants
  tails.strings, tails.format_arrays (Drakkar 0.6.1), tails.elfs_not_selected, tails.errors
  report_path = /cases/2026-11/strings/<sha256>.native_strings.json
```

| Parameter | |
|---|---|
| `input` | required, absolute: one APK, one XAPK, or one raw ELF |
| `out_dir` | required, absolute, no fallback: a large library yields hundreds of thousands of strings |
| `patterns` | `--native-strings`, repeatable: case-insensitive substrings; only the matching strings are kept, while the counts, `crates`, `c_libraries` and `crypto_constants` still cover every string |
| `min_length` | `--min-length`: minimum length in characters, at least 1 |
| `elf` | `--elf`: one ELF, by entry path, `<split>!<entry>` in an XAPK, or file name for a raw ELF |
| `xrefs` | `--xrefs`: for each string and constant, the AArch64 instructions forming its address and the function holding them |
| `crates` | `--crates`: the Rust crates named by source paths, and the banners of statically linked C libraries |
| `max_rows` | strings, and separately format arrays, returned inline across every ELF |
| `background`, `timeout_seconds` | as above; the timeout is the diff class |

`boundary` says how much of a string is proven: `nul` (text ending on a NUL
byte, only its end proven), `rust_fatptr` (a relocated Rust `&str` `{ptr, len}`
pair, start and end proven), `rust_code` (an address formed in AArch64 code
paired with an immediate length, proven but open to false positives such as a
`memcpy`'s source and size) and `heuristic` (no proven bound). `format_arrays`
lists each array of contiguous `{ptr, len}` pairs, the pieces of a Rust format
string or a table of `&str`; an entry of an array whose references were not
propagated can have an empty `xrefs` while its table is referenced.

An empty `xrefs` is not evidence that a string is unused: computed addresses, an
ADRP and its ADD far apart, encrypted or generated code and reads from another
library escape the scan. `rust_code` and `xrefs` exist only for AArch64. Every
`[AVERT]` and `[FAIL]` line of stderr comes back as a note. `drakkar_strings` is
the tool for the DEX string pool; `drakkar_legend` with topic `native_strings`
defines every field.

### Following a value through a native function

`drakkar_native_symex` runs `drakkar <apk> --native --native-symex=<function>`
with the options below: a propagation of symbolic values through one AArch64
function, path by path, with no execution and no solver. It answers where the
value read or written at each watched instruction comes from. The mode is in
Drakkar 0.6.1 as its `main` declares it in `Cargo.toml` (the `v0.6.1` tag predates
it); a Drakkar without it refuses the option, and its message comes back verbatim
in `errors` and in the notes.

```text
drakkar_native_symex {"apk": "/corpus/sample.apk", "out_dir": "/cases/2026-11/symex",
                      "function": "lib/arm64-v8a/libfoo.so@1a00",
                      "watch": ["1a40", "1a58"],
                      "peek": ["1a40:x1+0x10:16", "1a58:sp+8:8"],
                      "background": true}
→ argv: /corpus/sample.apk --native --native-symex=lib/arm64-v8a/libfoo.so@1a00
        --native-symex-watch=1a40,1a58 --native-symex-peek=1a40:x1+0x10:16,1a58:sp+8:8
        --format=json --json-out=/cases/2026-11/symex/report.json
  result.symex[]: elf, fn_start, fn_end, bound, entry, directed, budgets, paths_explored,
                  paths_cut, budget_hit, callees_abandoned, callees_incomplete,
                  forks_dropped, rounds, watches_count, calls_count, indirect_branches_count
  tails.watches: insn_addr, instruction, reached, results[] (by paths, cut at max_rows)
  tails.calls, tails.indirect_branches, tails.errors
  report_path = /cases/2026-11/symex/report.json
```

| Parameter | |
|---|---|
| `apk` | required, absolute: one APK, or one raw ELF |
| `function` | required: `<elf path\|*>@<hex address>`, passed as is to `--native-symex`; `*` takes every AArch64 ELF whose executable code holds the address |
| `watch` | hex addresses of the instructions to observe, joined into `--native-symex-watch`; Drakkar refuses a run without one |
| `peek` | `<watch>:<register>+<offset>:<length>` items, joined into `--native-symex-peek`: bytes of the symbolic memory just before that watch |
| `entry` | `--native-symex-entry`: hex address inside the function to start from |
| `depth`, `max_insns`, `max_paths`, `fragment_max`, `callee_forks`, `refine` | `--native-symex-depth`, `-max-insns`, `-max-paths`, `-fragment-max`, `-callee-forks`, `-refine` |
| `follow` | hex addresses of `bl` (or `b`) whose callee is followed whatever the depth, joined into `--native-symex-follow` |
| `undirected` | `--native-symex-undirected`: neither pruning nor ordering by distance to the watches |
| `out_dir`, `background`, `max_rows`, `timeout_seconds` | as for `drakkar_native`; the timeout is the class of `drakkar_native` with `disasm` |

A parameter left out adds no option, so Drakkar's default applies. The server
checks the form only — hex addresses (`0x` optional, as Drakkar reads them),
integers not negative, no empty item — and leaves every other refusal to Drakkar.

Each watch comes back with all its fields and its `results` sorted by `paths`
descending, cut at `max_rows` per watch, with `results_total` and
`results_truncated`; each result keeps its expressions (text and tree), `trace`,
`trace_truncated` and `peeks` whole. Each row of `watches`, `calls` and
`indirect_branches` also carries the `elf` and `fn_start` of its symex entry,
since `*` may yield one entry per ELF. A field absent from the report stays
absent. `drakkar_legend` with topic `native` defines every field, status and
expression form in its SYMEX section.

### Finding what refers to a native address

`drakkar_native_xrefs` runs `drakkar <apk> --native --native-xrefs=<elf|*>@<addresses>`:
for each address of an AArch64 ELF, with no execution, the function that holds
it, the direct branches to it (a function's callers), the instructions that form
or access its address, and the data words that hold it (method tables). The mode
is in Drakkar 0.6.1 as its `main` declares it in `Cargo.toml` (the `v0.6.1` tag
predates it); a Drakkar without it refuses the option, and its message comes back
verbatim in `errors` and in the notes.

```text
drakkar_native_xrefs {"apk": "/corpus/sample.apk", "out_dir": "/cases/2026-11/xrefs",
                      "elf": "lib/arm64-v8a/libfoo.so",
                      "addresses": ["1a00", "0x5010"]}
→ argv: /corpus/sample.apk --native --native-xrefs=lib/arm64-v8a/libfoo.so@1a00,0x5010
        --format=json --json-out=/cases/2026-11/xrefs/report.json
  result.xrefs[]: elf, target, section, function,
                  code_refs {total, truncated}, addr_refs {total, truncated},
                  data_refs {total, truncated}
  tails.code_refs: insn_addr, mnemonic, kind, function, elf, target
  tails.addr_refs: insn_addr, adrp_addr, kind, function, elf, target
  tails.data_refs: vaddr, section, relocated, elf, target
  tails.errors
  report_path = /cases/2026-11/xrefs/report.json
```

| Parameter | |
|---|---|
| `apk` | required, absolute: one APK, or one raw ELF |
| `elf` | path of the ELF in the APK (`elfs[].path` of `drakkar_native`, the file name for a raw ELF), or `*`; omitted, `*`: every AArch64 ELF with an allocated section holding the address |
| `addresses` | required: 1 to 64 hex addresses, `0x` optional, joined after `<elf>@` into `--native-xrefs` |
| `max` | `--native-xrefs-max`: references Drakkar keeps per list and per address; totals stay exact |
| `out_dir`, `background`, `max_rows`, `timeout_seconds` | as for `drakkar_native_symex`, timeout class included |

A parameter left out adds no option, so Drakkar's default applies. The server
checks the form only — hex addresses, a list neither empty nor over 64 distinct
addresses, `max` not negative — and leaves every other refusal to Drakkar.

The head has one entry per ELF and address, with `function` as Drakkar gives it
(absent when the address is not in executable code) and the `total` and
`truncated` of each list. Each tail holds the items of every entry in the
report's order, each with the `elf` and `target` of its entry, cut at
`max_rows`; its total counts the items present in the report. When Drakkar cut a
list itself (`truncated`), a note gives the exact total and points to `max`. A
field absent from the report stays absent. `drakkar_legend` with topic `native`
defines every field and kind in its XREFS section.

No reference is not a proof of absence: an indirect branch (`br`, `blr`), a
computed address, an ADRP and its ADD or LDR far apart, a jump table, or code
that is encrypted or generated at run time escape the search. A target with no
reference in any of the three lists gets a note saying so.

### Reading native data words

`drakkar_native_words` runs `drakkar <apk> --native --native-words=<elf|*>@<ranges>`:
8-byte words read at addresses of an AArch64 ELF, with no execution, relative
relocations applied, and what each one designates. The mode is in Drakkar 0.6.1
as its `main` declares it in `Cargo.toml` (the `v0.6.1` tag predates it); a
Drakkar without it refuses the option, and its message comes back verbatim in
`errors` and in the notes.

```text
drakkar_native_words {"apk": "/corpus/sample.apk", "out_dir": "/cases/2026-11/words",
                      "elf": "lib/arm64-v8a/libfoo.so",
                      "ranges": ["36ffbd0:6", "0x4a3c08:3"]}
→ argv: /corpus/sample.apk --native --native-words=lib/arm64-v8a/libfoo.so@36ffbd0:6,0x4a3c08:3
        --format=json --json-out=/cases/2026-11/words/report.json
  result.ranges[]: elf, start, count, vtable_like, size, align
  tails.words: index, offset, vaddr, section, raw, value, relocated, kind, function,
               at_start, target_section, text, text_truncated, elf, start
  tails.errors
  report_path = /cases/2026-11/words/report.json
```

| Parameter | |
|---|---|
| `apk` | required, absolute: one APK, or one raw ELF |
| `elf` | path of the ELF in the APK (`elfs[].path` of `drakkar_native`, the file name for a raw ELF), or `*`; omitted, `*`: every AArch64 ELF with an allocated section holding the start of the range |
| `ranges` | required: 1 to 64 `<hex address>:<count>` items, `0x` optional, count decimal from 1 to 512, joined after `<elf>@` into `--native-words` |
| `out_dir`, `background`, `max_rows`, `timeout_seconds` | as for `drakkar_native_xrefs`, timeout class included |

The server checks the form only — each range `address:count`, a hex address, a
count from 1 to 512, 1 to 64 ranges — and leaves every other refusal to Drakkar,
an address not aligned on 8 among them.

The head has one entry per range as Drakkar gives it, without its words; `size`
and `align` are there only when `vtable_like` is true. The `words` tail holds the
words of every range in the report's order, each with the `elf` and `start` of its
range, cut at `max_rows`. `kind` is `code` (with `function` and `at_start`), `data`
(with `target_section`, and `text` and `text_truncated` when the target is text),
`int`, or `none` when the word has no bytes in the file (no `raw`, no `value`). A
field absent from the report stays absent. `drakkar_legend` with topic `native`
defines every field in its WORDS section.

`vtable_like` is a hint, not a proof: any three words can have the shape of a
Rust vtable header, and a note says so whenever one range has it;
`drakkar_native_vtables` is the tool that lists the tables. Only relative
relocations are applied: a word relocated by `R_AARCH64_ABS64` or by a packed
APS2 format keeps its file value. In a position-independent ELF a word that is
not relocated is always `int`.

### Listing Rust method tables

`drakkar_native_vtables` runs `drakkar <apk> --native --native-vtables=<elf|*>`
with the filters below: the Rust method tables (destructor, size, alignment,
methods) of an AArch64 ELF, recognised by their shape in read-only and RELRO
data, with no execution. The mode is in Drakkar 0.6.1 as its `main` declares it
in `Cargo.toml` (the `v0.6.1` tag predates it); a Drakkar without it refuses the
option, and its message comes back verbatim in `errors` and in the notes.

```text
drakkar_native_vtables {"apk": "/corpus/sample.apk", "out_dir": "/cases/2026-11/vtables",
                        "elf": "lib/arm64-v8a/libfoo.so",
                        "fn": ["36ffbd0"], "refs": true}
→ argv: /corpus/sample.apk --native --native-vtables=lib/arm64-v8a/libfoo.so
        --native-vtables-fn=36ffbd0 --native-vtables-refs
        --format=json --json-out=/cases/2026-11/vtables/report.json
  result.vtables[]: elf, tables_total, tables_matched, truncated
  tails.tables: vaddr, section, drop, size, align, methods_count, methods[],
                matched, addr_refs, data_refs, elf
  tails.errors
  report_path = /cases/2026-11/vtables/report.json
```

| Parameter | |
|---|---|
| `apk` | required, absolute: one APK, or one raw ELF |
| `elf` | path of the ELF in the APK, or `*`; omitted, `*`: every AArch64 ELF |
| `fn` | `--native-vtables-fn`: 1 to 64 hex addresses; keep the tables whose destructor or a method is one of them, each then with `matched`, the offsets where it was found (`0x0` for the destructor) |
| `slot` | `--native-vtables-slot`: offset, `0x` hex or decimal; keep the tables with a method there (Drakkar wants a multiple of 8, at least `0x18`) |
| `size` | `--native-vtables-size`: `0x` hex or decimal; keep the tables of that size |
| `at` | `--native-vtables-at`: 1 to 64 hex addresses; keep the tables starting at one of them |
| `max` | `--native-vtables-max`: tables Drakkar renders per ELF; `tables_total` and `tables_matched` stay exact |
| `refs` | `--native-vtables-refs`: the instructions forming and the data words holding each rendered table's address, that is who builds it |
| `out_dir`, `background`, `max_rows`, `timeout_seconds` | as for `drakkar_native_xrefs`, timeout class included |

A parameter left out adds no option, so Drakkar's default applies; filters
combine with AND. The server checks the form only — hex addresses, lists of 1 to
64 distinct addresses, `slot` and `size` in `0x` hex or decimal and passed as
given, `max` not negative — and leaves every other refusal to Drakkar.

The head has one entry per ELF with its counters as Drakkar gives them. The
`tables` tail holds every table whole, `methods` (offset, value, function),
`matched`, `addr_refs` and `data_refs` included when present, each with its
`elf`, cut at `max_rows`. When Drakkar cut the list itself (`truncated`), a note
gives `tables_matched` and `tables_total` and recalls the filters and `max`; an
ELF where no table matched gets a note too. A field absent from the report stays
absent. `drakkar_legend` with topic `native` defines every field in its VTABLES
section.

The mode returns candidates. A function in a table does not prove that a given
indirect call targets it. Detection is structural: a block of data with that
shape is rendered as a table, a table without method is not found, two adjacent
tables can be merged, and a table relocated other than by a relative relocation
(`R_AARCH64_ABS64`, packed APS2, an `ET_EXEC` without relative relocations) is
missed. No reference to a table is not a proof either: a computed address or an
ADRP and its ADD far apart escape `refs`.

### Labelling native functions by their strings

`drakkar_native_labels` runs `drakkar <apk> --native --native-labels=<elf|*>`
with the filters below: for each function of an AArch64 ELF, with no execution,
the strings it references and a readable label — the inverse index of
`drakkar_native_strings` xrefs. It serves to name the functions of a stripped
Rust binary and to find the functions referencing a text. The mode is on
Drakkar's `feat/native-labels` branch, not yet merged; a Drakkar without it
refuses the option, and its message comes back verbatim in `errors` and in the
notes.

The label is, in this order: a function name (`label_kind` `fn_name`: the
identifier after a leading `] `, or a lowercase bracketed tag holding `_`), else
a log tag (`log_tag`), else a `.rs` source path (`source_path`), else `none`. A
string reached through a small fragment called by more than `fragment_fanout`
functions is `shared`: it stays in `strings[]` but serves neither the label nor
`match`, and a function whose strings are all shared is rendered only when `fn`
asks for it.

```text
drakkar_native_labels {"apk": "/corpus/sample.apk", "out_dir": "/cases/2026-11/labels",
                       "elf": "lib/arm64-v8a/libapp.so",
                       "match": ["connect"], "strings_max": 20}
→ argv: /corpus/sample.apk --native --native-labels=lib/arm64-v8a/libapp.so
        --native-labels-match=connect --native-labels-strings-max=20
        --format=json --json-out=/cases/2026-11/labels/report.json
  result.labels[]: elf, functions_total, functions_matched, truncated, and every
                   other ELF-level counter of the report
  tails.functions: every field of each function as Drakkar writes it (fn_start, fn_end,
                   bound, label, label_kind, all_tags, strings_total, strings_truncated,
                   strings[] …), elf
  tails.errors
  report_path = /cases/2026-11/labels/report.json
```

| Parameter | |
|---|---|
| `apk` | required, absolute: one APK, or one raw ELF |
| `elf` | path of the ELF in the APK, or `*`; omitted, `*`: every AArch64 ELF |
| `fn` | `--native-labels-fn`: 1 to 64 hex addresses; keep the functions containing one of them |
| `match` | `--native-labels-match`: substrings, case ignored; keep the functions with a string containing one of them |
| `max` | `--native-labels-max`: functions Drakkar renders per ELF; `functions_total` and `functions_matched` stay exact |
| `strings_max` | `--native-labels-strings-max`: strings Drakkar renders per function; `strings_total`, `label` and `all_tags` stay computed on all of them |
| `fragment_fanout` | `--native-labels-fragment-fanout`: callers above which a string reached through a small fragment is shared, kept out of `label`, `names`, `all_tags` and `match` |
| `out_dir`, `background`, `max_rows`, `timeout_seconds` | as for `drakkar_native_xrefs`, timeout class included |

A parameter left out adds no option, so Drakkar's default applies; filters
combine with AND. The server checks the form only — hex addresses, a list of 1 to
64 distinct addresses, patterns neither empty nor holding a comma (Drakkar splits
on it), integers not negative — and leaves every other refusal to Drakkar.

The report of this mode is still evolving, so nothing is filtered or renamed: the
head carries every ELF-level field but the `functions` array, and the `functions`
tail every field of each function, unknown ones included, plus its `elf`, cut at
`max_rows`. When Drakkar cut the list itself (`truncated`), a note gives
`functions_matched` and `functions_total` and recalls the filters and `max`; an
ELF where no function matched gets a note too. A field absent from the report
stays absent. `drakkar_legend` with topic `native` defines every field in its
LABELS section.

The label is a reading aid, not a proven name. A string attached through a small
fragment (`via_fragment`) belongs to one of the fragment's callers, not
necessarily to all of them; an indirect, conditional or inner call to the
fragment is not seen. A function whose strings escape the scan — a computed
address, an ADRP and its ADD far apart — does not appear.

### Finding who touches a structure field

`drakkar_native_find` runs `drakkar <apk> --native --native-find=<elf|*>
--native-find-off=<o1,o2,…>` with the filters below: over the whole code of an
AArch64 ELF, with no execution, the instructions that read (`load`) or write
(`store`) a structure field at a given offset from a base register — `ldr` and
`str` families, pairs included — or form its address (`addr`: `add` or `sub`
of an immediate), with per-function counts by offset. It serves to find the
functions that copy a field from one structure to another. The mode is merged
into Drakkar's main (PR #54); the three below are still on Drakkar's
`feat/native-find` branch, not yet merged. A Drakkar without a mode refuses its
option, and its message comes back verbatim in `errors` and in the notes.

```text
drakkar_native_find {"apk": "/corpus/sample.apk", "out_dir": "/cases/2026-11/find",
                     "elf": "lib/arm64-v8a/libapp.so", "offsets": ["0x16a", "-0x8"],
                     "access": ["load", "store"], "size": [1]}
→ argv: /corpus/sample.apk --native --native-find=lib/arm64-v8a/libapp.so
        --native-find-off=0x16a,-0x8 --native-find-access=load,store
        --native-find-size=1 --format=json --json-out=/cases/2026-11/find/report.json
  result.find[]:   elf, matches_total, functions_total, truncated, and every other
                   ELF-level field of the report
  tails.functions: every function whole (fn_start, fn_end, bound, counts[] …), elf
  tails.matches:   every match whole (insn_addr, mnemonic, operands, access, size,
                   base, offset, function …), elf
  tails.errors
  report_path = /cases/2026-11/find/report.json
```

| Parameter | |
|---|---|
| `apk` | required, absolute: one APK, or one raw ELF |
| `elf` | path of the ELF in the APK, or `*`; omitted, `*`: every AArch64 ELF |
| `offsets` | `--native-find-off`, required: 1 to 16 hex offsets, `0x` optional, a leading `-` allowed; always passed attached with `=`, so a negative offset is never read as an option |
| `access` | `--native-find-access`: a subset of `load`, `store`, `addr` |
| `size` | `--native-find-size`: widths in bytes among 1, 2, 4, 8, 16; no effect on `addr` |
| `base` | `--native-find-base`: `any`, `sp` or `nosp`; Drakkar leaves `sp` out by default |
| `in` | `--native-find-in`: 1 to 64 hex addresses; keep the functions containing one of them |
| `max` | `--native-find-max`: matches Drakkar renders per ELF; `matches_total`, `functions_total` and `functions[]` stay exact |
| `out_dir`, `background`, `max_rows`, `timeout_seconds` | as for `drakkar_native_labels`, timeout class included; `max_rows` cuts the `functions` and the `matches` tails each |

The head carries every ELF-level field but the `functions` and `matches`
arrays; `functions[]`, which Drakkar never caps, goes whole to its own tail and
never in the head, and `matches[]` to another, each element with its `elf`, both
cut at `max_rows`. When Drakkar cut the matches (`truncated`), a note gives
`matches_total` and `functions_total` and recalls the offsets, the filters and
`max`; an ELF with no match gets a note recalling that the stack pointer is left
out as a base by default. `drakkar_legend` with topic `native` defines every
field in its FIND section.

An offset names a field only within one given structure: the same offset serves
other structures, so the result is a list of candidates. An access through a
pointer computed first (`add`, then a load at offset 0) shows as `addr`, not as
`load` or `store`; an access inside an outlined fragment is reported in the
fragment, not in its callers; an offset held in a register, or a copy through
`memcpy`, escapes the mode; the limits of the code walk apply.

### Pairing indirect calls with their slot

`drakkar_native_vcalls` runs `drakkar <apk> --native --native-vcalls=<elf|*>
--native-vcalls-slot=<o1,o2,…>` with the filters below: over the whole code of
an AArch64 ELF, with no execution, Drakkar pairs an 8-byte load at a requested
offset with the `blr` or `br` that jumps through the loaded register, including
when the jump sits in an outlined fragment reached by `bl`: `call_addr` is then
the caller's `bl` and `jump_addr` the fragment's `br`. The mode needs a Drakkar
later than 0.11.0; an older one refuses the option, and its message comes back
verbatim in `errors` and in the notes.

```text
drakkar_native_vcalls {"apk": "/corpus/sample.apk", "out_dir": "/cases/2026-11/vcalls",
                       "elf": "lib/arm64-v8a/libapp.so", "slots": ["0x18", "-0x8"]}
→ argv: /corpus/sample.apk --native --native-vcalls=lib/arm64-v8a/libapp.so
        --native-vcalls-slot=0x18,-0x8
        --format=json --json-out=/cases/2026-11/vcalls/report.json
  result.vcalls[]: elf, matches_total, functions_total, truncated, and every other
                   ELF-level field of the report
  tails.functions: every function whole (fn_start, fn_end, bound, counts[] {slot,
                   calls}), elf
  tails.matches:   every match whole (fn_start, fn_end, call_addr, jump_addr,
                   mnemonic, target_reg, slot, load_addr, via_fragment,
                   load_in_fragment, shared, fragment_callers, table_src,
                   self_src), elf
  tails.errors
  report_path = /cases/2026-11/vcalls/report.json
```

| Parameter | |
|---|---|
| `apk` | required, absolute: one APK, or one raw ELF |
| `elf` | path of the ELF in the APK, or `*`; omitted, `*`: every AArch64 ELF |
| `slots` | `--native-vcalls-slot`, required: 1 to 16 hex offsets, `0x` optional, a leading `-` allowed; always passed attached with `=`, so a negative offset is never read as an option |
| `in` | `--native-vcalls-in`: 1 to 64 hex addresses; keep the functions containing one of them |
| `max` | `--native-vcalls-max`: matches Drakkar renders per ELF; `matches_total`, `functions_total` and `functions[]` stay exact |
| `fragment_fanout` | `--native-vcalls-fragment-fanout`: callers above which a jump inside a fragment is shared |
| `out_dir`, `background`, `max_rows`, `timeout_seconds` | as for `drakkar_native_find`, timeout class included; `max_rows` cuts the `functions` and the `matches` tails each |

The head carries every ELF-level field but the `functions` and `matches`
arrays, which go whole to two tails, each element with its `elf`, both cut at
`max_rows`. When Drakkar cut the matches (`truncated`), a note gives
`matches_total` and `functions_total` and recalls the slots, the filters and
`max`; an ELF with no match gets a note too. `drakkar_legend` with topic
`native` defines every field in its VCALLS section.

The matches are candidates: an offset alone does not name a table, as every
table with a method at that offset shares it, and the register state is lost at
joins, so a load and a jump on either side of a join are not paired. No match
is therefore not proof that no call goes through the slot.

### Tracing a value back to its sources

`drakkar_native_slice` runs `drakkar <apk> --native --native-slice=<elf|*>@<fn>
--native-slice-at=<q1,q2,…>`: from a register or a memory zone read just before
an instruction of one AArch64 function, with no execution, Drakkar walks the
data flow graph backwards on every path at once — the set of locations still
sought at each point, a union at each join, a fixed point at each loop — and
lists where the value comes from. Where `drakkar_native_symex` follows values
forwards, path by path, this mode answers "where does this come from" without
enumerating paths.

```text
drakkar_native_slice {"apk": "/corpus/sample.apk", "out_dir": "/cases/2026-11/slice",
                      "function": "lib/arm64-v8a/libapp.so@0x2f000",
                      "at": ["0x2f3c0:x0+0x5a9:1", "0x2f3d4:x8"], "depth": 2}
→ argv: /corpus/sample.apk --native --native-slice=lib/arm64-v8a/libapp.so@0x2f000
        --native-slice-at=0x2f3c0:x0+0x5a9:1,0x2f3d4:x8 --native-slice-depth=2
        --format=json --json-out=/cases/2026-11/slice/report.json
  result.slices[]: elf, fn_start, fn_end, bound, and queries[] reduced to at,
                   location, complete, steps, sources_total, sources_truncated,
                   state[], sources_state (with state)
  tails.sources:   every source whole (kind, location or value, insn_addr,
                   call_target, bytes, chain[], aliases[], state_stores[] …),
                   elf, fn_start, query_at, query_location
  tails.errors
  report_path = /cases/2026-11/slice/report.json
```

| Parameter | |
|---|---|
| `apk` | required, absolute: one APK, or one raw ELF |
| `function` | `--native-slice`, required: `<elf path\|*>@<hex address>`, passed as is |
| `at` | `--native-slice-at`, required: 1 to 16 queries `<hex address>:<location>`, none holding a comma; a location is a register (`x8`, `sp`) or `<register>+<offset>:<length>` (`x0+0x5a9:1`), read with the register's value just before the instruction |
| `depth` | `--native-slice-depth`: levels of called functions followed; outlined fragments are always walked through |
| `follow` | `--native-slice-follow`: hex addresses of `bl` (or `b`) followed whatever the depth |
| `max_steps` | `--native-slice-max-steps`: fixed-point iterations per query |
| `max_sources` | `--native-slice-max-sources`: sources Drakkar renders per query; `sources_total` stays exact |
| `state` | `--native-slice-state`: 1 to 4 registers among `x0`..`x7`, joined with commas, whose pointed memory at function entry persists from one call to the next (an async task's state); needs a Drakkar later than 0.12.0; omitted, no option |
| `out_dir`, `background`, `max_rows`, `timeout_seconds` | as for `drakkar_native_labels`, timeout class included; `max_rows` cuts the `sources` tail |

The server checks the form of `function` and of each query — a hex address, a
colon, a non-empty location — and leaves the grammar of a location to Drakkar.
It refuses a `state` register outside `x0`..`x7`, or a fifth distinct one,
before running Drakkar, citing the element refused.
The head holds one entry per function, every entry-level field as is, its
queries without their sources; the `sources` tail every source whole, chain
included, with the `elf` and `fn_start` of its function and the `at` and
`location` of its query as `query_at` and `query_location`, since a source has a
`location` of its own. A source whose path assumed a stack reload equal to a
spill carries `aliases`, the sorted addresses of those reloads, and holds only
if the reloaded register does hold what was spilled. A note names each query
whose `complete` is false — the `max_steps` budget or the `max_sources` cap was
reached, the result is partial — each query without any source, and each query
with sources resting on `aliases` or cut at `alias_depth`, with their count over
the whole report, not only the rows kept by `max_rows`. `drakkar_legend` with
topic `native` defines every field in its SLICE section.

`state` declares that the memory each listed register points to at function
entry persists from one call of the function to the next, as the state of an
async task whose `poll` stores a value and returns, the next call reading it
back. A zone based on a declared register that reaches the entry keeps its
`init_mem` source and is also sought from just after each write of the
function, or of an outlined fragment it calls, that covers it; at most 2 such
hops per path. Each query in the head carries `state`, the declared registers
(an empty array without the option), and `sources_state`, the number of
sources carrying `state_stores`, when Drakkar renders it. A source reached
through a hop carries `state_stores`, the addresses of the writes taken, as is:
it holds only if an earlier call of the function executed these writes. A note
names each query with such sources, with their count over the whole report,
and another each `unknown` source with `reason` `state_depth`, a third hop not
taken. The option needs a Drakkar later than 0.12.0: an older one refuses it,
and its message comes back verbatim in `errors` and in the notes.

Every path of the flow graph is covered, impossible ones included: sources may
be too many, never too few within the model and the budget, and `complete` says
whether the budget cut. Different memory bases are assumed disjoint, except that
an 8-byte register reloaded from a stack slot of the function where an 8-byte
register was spilled, the spill reaching the reload, may hold the spilled value:
a possibility that adds sources and never removes one. Only the function's own
stack is tracked, so a write through a pointer computed otherwise (a heap
structure, a task's state not declared in `state`) is not seen, nor a spill
made in an outlined fragment, in a called function or narrower than 8 bytes. A
write made by a called function that is not followed comes out as a `call`
source, not as a value. An unresolved indirect jump cuts the walk on that path,
with an `unknown` source; an `unknown` source with `reason` `alias_depth` marks
a step not taken because it would have assumed more than 2 reloads on the path,
and carries the `aliases` already assumed.

With a Drakkar later than 0.12.0, even without `state`, a `br` whose jump table
resolves is followed and is no longer an `indirect_branch` source. Outside the
model even with `state`: a value put in the state by the function that creates
the task, before the first call, still comes out as `init_mem`, and a `memcpy`
into the state is not followed.

### Crossing indirect calls through method tables

`drakkar_native_async_graph` runs `drakkar <apk> --native
--native-async-graph=<elf|*>` with at least one query: a graph of the functions
of an AArch64 ELF whose edges carry their proof — `call` when F holds a `bl` or
`b` to the start of G (`insn_addr`), `makes` when F forms the address of a Rust
method table of which G is a method or the destructor (`insn_addr`,
`adrp_addr`, `table`, `offset`). In Rust an async task or a closure passed as a
trait object is such a table, and the code creating the object forms its
address: the graph goes on where the call graph stops at an indirect call. A
fragment is a bounded function of at most 64 bytes, neither the destructor nor a
method of a detected table, that another function calls by `bl` or `b`: an edge
leaving it is raised to each of its callers, with `via_fragment`. A small
function that is a table entry, or that nothing calls directly, keeps its edges
under its own start, without `via_fragment`, so a small trait method wrapping a
task keeps its `makes` edge. Data words holding a table's address come apart in
`stores`.

```text
drakkar_native_async_graph {"apk": "/corpus/sample.apk", "out_dir": "/cases/2026-11/graph",
                            "elf": "lib/arm64-v8a/libapp.so",
                            "path": ["0x2f3c0:0x41a00"], "kinds": ["call", "makes"]}
→ argv: /corpus/sample.apk --native --native-async-graph=lib/arm64-v8a/libapp.so
        --native-async-path=0x2f3c0:0x41a00 --native-async-kinds=call,makes
        --format=json --json-out=/cases/2026-11/graph/report.json
  result.async_graph[]: elf, tables_total, and queries[] reduced to kind,
                        requested, resolved, nodes_total, edges_total, truncated,
                        paths_total (path)
  tails.nodes, tails.edges, tails.paths, tails.stores: every item whole, elf,
                        query (the index of its query); a path comes as
                        {elf, query, edges: [...]}
  tails.errors
  report_path = /cases/2026-11/graph/report.json
```

| Parameter | |
|---|---|
| `apk` | required, absolute: one APK, or one raw ELF |
| `elf` | path of the ELF in the APK, or `*`; omitted, `*`: every AArch64 ELF |
| `from` | `--native-async-from`: 1 to 64 hex addresses; the descendants of the functions containing them |
| `to` | `--native-async-to`: 1 to 64 hex addresses; their ancestors |
| `path` | `--native-async-path`: pairs `<hex a>:<hex b>`; the shortest paths from the function containing a to the one containing b, at most 16 per pair |
| `depth` | `--native-async-depth`: maximum depth for `from` and `to`, maximum path length for `path` |
| `max` | `--native-async-max`: nodes Drakkar renders per query; the totals stay exact |
| `kinds` | `--native-async-kinds`: a subset of `call`, `makes` |
| `out_dir`, `background`, `max_rows`, `timeout_seconds` | as for `drakkar_native_labels`, timeout class included; `max_rows` cuts each of the four tails |

The server refuses a call with none of `from`, `to` and `path` before Drakkar
runs, checks the form of the addresses and of the kinds, and leaves every other
refusal — an address outside every function, a depth above Drakkar's maximum —
to Drakkar. A note gives the exact totals when Drakkar cut a query, and another
names a path query without path, recalling that an absent path is not proof.
`drakkar_legend` with topic `native` defines every field in its ASYNC_GRAPH
section.

`makes` says that F creates an object of which G is a method, not that G is
called, nor when. A table passed through a structure field or an argument
escapes the graph: only its creation is seen. The limits of table detection and
of reference search apply. A path is a possible path, not an executed one.

### Listing the fields a deserializer reads

`drakkar_native_fields` runs `drakkar <apk> --native --native-fields=<elf|*>`
with the filters below: per function of an AArch64 ELF, with no execution, the
field names a deserializer generated by serde or prost references, often
several times in the same function. The functions referencing many of them are
the structures the binary reads from JSON or protobuf. A candidate name is a
string of 2 to 64 characters with proven bounds (`rust_fatptr` or
`rust_code`) shaped like an identifier; a name referenced in an outlined
fragment goes to each of its callers (`via_fragment`), and is neither counted
nor rendered when the fragment has more than `fragment_fanout` callers. The
mode does not compute where a field is stored: `sites` gives the instructions to
start `drakkar_native_slice` or `drakkar_native_symex` from.

```text
drakkar_native_fields {"apk": "/corpus/sample.apk", "out_dir": "/cases/2026-11/fields",
                       "elf": "lib/arm64-v8a/libapp.so", "name": ["access_token"]}
→ argv: /corpus/sample.apk --native --native-fields=lib/arm64-v8a/libapp.so
        --native-fields-name=access_token
        --format=json --json-out=/cases/2026-11/fields/report.json
  result.fields[]: elf, functions_total, functions_matched, truncated, and every
                   other ELF-level field of the report
  tails.functions: every function whole (fn_start, fn_end, bound, struct_names[],
                   fields_count, fields[] with sites[], callers[] …), elf
  tails.errors
  report_path = /cases/2026-11/fields/report.json
```

| Parameter | |
|---|---|
| `apk` | required, absolute: one APK, or one raw ELF |
| `elf` | path of the ELF in the APK, or `*`; omitted, `*`: every AArch64 ELF |
| `fn` | `--native-fields-fn`: 1 to 64 hex addresses; only the functions containing one of them, the candidacy condition then not applying |
| `name` | `--native-fields-name`: exact names, case sensitive, none empty and none holding a comma; only the functions referencing one of them |
| `min` | `--native-fields-min`: distinct candidate names a function needs to be a candidate deserializer |
| `fragment_fanout` | `--native-fields-fragment-fanout`: callers above which a name reached through a fragment is neither counted nor rendered |
| `max` | `--native-fields-max`: functions Drakkar renders per ELF; `functions_total` and `functions_matched` stay exact |
| `out_dir`, `background`, `max_rows`, `timeout_seconds` | as for `drakkar_native_labels`, timeout class included |

The head carries every ELF-level field but the `functions` array; the
`functions` tail every function whole, fields, sites, struct names and callers
included, plus its `elf`, cut at `max_rows`. When Drakkar cut the list
(`truncated`), a note gives `functions_matched` and `functions_total` and
recalls the filters and `max`; an ELF where no function matched gets a note too.
`drakkar_legend` with topic `native` defines every field in its FIELDS section.

A referenced identifier is not necessarily a field: a column name, a
configuration key or an enum variant has the same shape. A function that reads
its names through a data table rather than through addresses formed in code
escapes the mode. The mode says neither where a field is stored nor its type.
The limits of string references and of fragment attachment apply.

### Reading a Flutter snapshot

`drakkar_dart_snapshot` (Drakkar 0.5.0) reads the four `_kDart*Snapshot*` blobs
of each `lib/*/libapp.so`, located by `.dynsym` or, failing that, by the snapshot
magic — or of one raw ELF passed as `apk` and recognised by its magic. Nothing is
extracted and nothing is executed.

```text
drakkar_dart_snapshot {"apk": "/corpus/flutter.apk", "out_dir": "/cases/2026-11/dart",
                       "calibrate": ["Hello world", "api/v1/login", "Bearer "]}
→ result.sha256, result.summary
  tails.libraries: path, sha256, sections[], missing_symbols, strings_unavailable, anomalies
  tails.errors
  report_path = /cases/2026-11/dart/report.json
```

| Parameter | |
|---|---|
| `apk` | required, absolute: one APK, or one raw ELF |
| `out_dir` | required, absolute, no fallback: `report.json` holds every string entry |
| `max_rows` | Drakkar's `--dart-max-rows`, omitted unless set: how many entries per data image Drakkar writes into `report.json`, `0` for all. Never a preview size — the entries never come back inline |
| `calibrate` | witnesses, repeatable: texts expected in clear in the data image, each one visible in the argv; an empty or blank witness is refused |

Each row of `sections` carries `symbol`, `blob_index`, `file_offset`, `vaddr`,
`size`, `elf_section`, the `header` (`magic_ok`, `length`, `kind`,
`version_hash` whole, `known_version`, `features`, `compressed_pointers`,
`errors`), the `serialized` and `data_image` spans, and for a data blob the
counters of its string scan (`candidates`, `accepted`, `rejected`,
`entries_total`, `entries_returned`, `truncated`) and `strings_unavailable`.

**The string entries never come back inline.** A real Flutter APK yields more
than 80 000 of them; they are in `report.json` under
`libraries[].sections[].strings.entries`, and the counters say how many there are
and whether `max_rows` cut them. The enumeration is heuristic and only runs for a
snapshot version Drakkar knows or a layout calibration found.

**Calibration is optional.** Without a witness no calibration runs, and the
sections carry no `calibration` at all. With witnesses, each data blob gets one:
`outcome`, `not_run_reason`, `witnesses_total`, `witnesses_found`,
`witnesses_in_data_image`, `witnesses_explained`, `data_image_verdict`,
`witness_zones` (the witnesses' occurrences summed per zone: serialized part,
data image, outside), `inferred`, `word_size`, `known_version_literal`. `outcome`
is `not_run` when witnesses were given but the blob's strings cannot be read, and
`not_run_reason` says why; too few witnesses is `insufficient_witnesses`. The
per-witness detail, and the evidence of each inferred layout, come back inline
only when they are a handful; past that only the counts are here, and the detail
is in `report.json`.

`drakkar_legend` with topic `dart_snapshot` prints Drakkar's own definition of
every field: what `heuristic` means, the values of `layout_source`, the keys of
`rejected`, and the calibration outcomes (`calibrated`, `insufficient_witnesses`,
`witness_not_found`, `witnesses_not_all_found`, `witnesses_outside_data_image`,
`no_layout_explains_witnesses`, `ambiguous_layout`, `not_run`).

## Muninn, the reasoning record

An analysis through this server is a chain: Drakkar calls, then statements
drawn from what they returned, then statements drawn from those. Muninn
records that chain so that it can be checked afterwards. Each Drakkar
call becomes an **observation**, recorded by the server itself — the model can
neither create nor alter one. The model records its **claims** through the
`trace_*` tools, and every claim has to cite the observations, or the earlier
claims, it rests on.

Drakkar is the only source of observations. Nothing here integrates jadx,
Ghidra or any other tool; the [annotations export](docs/annotations-format.md)
is how other tools read the result.

### Two binaries, one writer

| Binary | Role | Opens the database |
|---|---|---|
| `mcp-drakkar` | the only writer: records observations, takes claims through `trace_*` | read-write, WAL mode; no HTTP server |
| `drakkar-muninn` | the only reader: web UI, JSON API, exports | read-only (`file:<path>?mode=ro`); never writes |

Both use SQLite through a pure-Go driver (`modernc.org/sqlite`), so the release
binaries stay `CGO_ENABLED=0`. Both set a busy timeout, and `drakkar-muninn`
can read while `mcp-drakkar` is writing. A read-only open of a WAL database
needs the `-wal` and `-shm` files next to it, or a directory where SQLite can
create them.

### Turning it on

Muninn is opt-in. Set `DRAKKAR_MUNINN_DB` in `mcp-drakkar`'s environment to
the absolute path of a SQLite file; it is created if absent.

```json
{
  "mcpServers": {
    "drakkar": {
      "command": "mcp-drakkar",
      "env": { "DRAKKAR_MUNINN_DB": "/Users/me/analyses/muninn.db" }
    }
  }
}
```

Unset, nothing changes: no file is opened, no envelope gains a field, and every
`trace_*` tool answers that Muninn is disabled and how to enable it. A
relative path, or a file that cannot be opened, is logged on stderr and leaves
Muninn off; the server still starts. A Muninn database whose schema version this
build does not know is refused, by both binaries.

### Sessions and parallel agents

A session belongs to the `mcp-drakkar` process, that is the MCP connection,
that started it. Several agents can share one `DRAKKAR_MUNINN_DB`, each through
its own `mcp-drakkar`, and trace in parallel: each has its own sessions, and
nothing one does adds to, or closes, another's.

At startup each `mcp-drakkar` draws a random owner token (`crypto/rand`, hex).
It is kept in memory and stored nowhere but in the `owner` column of the
sessions it holds, next to an `owner_label` for display: the MCP client name and
version from the initialize request, the PID and the start time, for example
`Claude/1.2 pid 4242 2026-12-01T08:40:00Z`. The process also keeps its current
session in memory: `trace_session_start` and `trace_session_resume` set it,
`trace_session_close` clears it.

- Every Drakkar call is recorded in the current session captured when the call
  starts. A background job captures it when it is started, writes it to
  `job.json` as `session_id`, and is recorded in that session when it ends,
  not in whatever is current then. A job started with no session records
  nothing, even if a session opens before it ends; a job whose session was
  closed before it ended records nothing, and its envelope says so.
- `trace_session_start` closes the session this process had open, if any, and
  never another process's.
- `trace_claim` and `trace_retract` always write to the caller's current
  session and take no `session_id`; a claim citing an observation or a claim of
  another session is refused.
- `trace_export` and `trace_export_annotations` read any session by
  `session`.

The owner token is lost when the process ends. After a restart,
`trace_session_resume {session}` makes an open session the new process's
current one. A session held by another owner is refused, as the server cannot
tell whether that process is still alive; `force` takes it over, and the former
owner can no longer write to it. A closed session cannot be resumed.

**Migration.** Schema version 2 adds `owner` and `owner_label` to `sessions`
and drops the unique index that allowed one open session per database. The
first `mcp-drakkar` to open a version-1 database migrates it, in one
transaction; `drakkar-muninn` refuses a version-1 database until then. Sessions
created before have an empty owner: they stay readable and exportable, and must
be resumed with `trace_session_resume`, no `force` needed, to be written to.

Then serve it:

```sh
drakkar-muninn -db /Users/me/analyses/muninn.db      # or DRAKKAR_MUNINN_DB
# http://127.0.0.1:8765/
```

| Flag | Default | |
|---|---|---|
| `-db` | `$DRAKKAR_MUNINN_DB` | absolute path of the Muninn database |
| `-addr` | `127.0.0.1:8765` | where to listen; anything but `127.0.0.1`, `::1` or `localhost` is refused at startup |
| `-version` | | prints name, version, commit, target and Go, like `mcp-drakkar -version` |

The API has no authentication, which is why it only listens on loopback, and
it refuses requests whose `Host` is not a loopback name, so a web page elsewhere
cannot reach it through DNS rebinding.

### Data model

| Table | Holds | Written by |
|---|---|---|
| `sessions` | `id`, `title`, `created_at`, `closed_at`, `owner` (the token of the process that may write to it, never exported), `owner_label`; several may be open at once | `trace_session_start`, `trace_session_resume`, `trace_session_close` |
| `observations` | one Drakkar call: `tool`, `job_id`, exact `argv`, `drakkar_version`, `server_version`, `exit_code`, `complete`, `timed_out`, `cancelled`, `out_dir`, `report_path`, `envelope_sha256`, `report_sha256` | the server, after `envelope.json` is written |
| `observation_inputs` | `path` and `sha256` of each argv element that names an existing regular file outside `out_dir` | the server |
| `claims` | `text`, `kind`, optional `confidence` | `trace_claim`, `trace_retract` |
| `claim_supports` | claim → observation | `trace_claim` |
| `claim_derivations` | claim → earlier claim | `trace_claim`, `trace_retract` |
| `anchors` | where in a sample a claim points, read from a named observation | `trace_claim` |
| `triples` | `subject`, `predicate`, `object` summarising a claim | `trace_claim` |
| `schema_version` | the schema version; an unknown one is refused | the server, once |

Every id is a UUID v4. Every hash is a whole SHA-256, computed by streaming the
file. Observations, claims, citations, anchors and triples are never updated or
deleted — SQLite triggers refuse it — and a session can only be closed, once,
or handed to another owner while open.

An observation is recorded only in the session current when the call started;
a call made with no session is not recorded, and says nothing about it. Its
inputs are the argv elements, or the values of `--flag=value` elements, that
are absolute paths
to existing regular files outside the call's `out_dir`; `argv[0]`, the engine,
is identified by `drakkar_version` instead. `envelope.json` is hashed as
written, before `observation_id` is added to the answer, so the file on disk
never carries the id. A Muninn failure never fails the call: it adds a note to
the envelope, and the call has no `observation_id`. For a background job,
`observation_id` appears in `drakkar_job_status` once the job has ended.

Claim kinds and what each must cite:

| `kind` | Must cite |
|---|---|
| `fact` | at least one observation in `supports` |
| `inference` | at least one observation or claim |
| `conclusion` | at least one observation or claim |
| `hypothesis` | nothing |
| `retraction` | exactly one claim in `derives_from`: the one it withdraws; no anchor |

A claim is refused, with every violation listed and nothing stored, when the
caller has no open session of its own; when a cited id does not exist or
belongs to another session; when an id is cited twice; when its kind's rule
above is broken; when a fact cites a hypothesis in `derives_from` (R3 of the
[graph checks](#graph-checks)); when an observation or claim it cites was
created after it (R5); or when an
anchor breaks its schema, names an observation that is unknown or from another
session, or names a sample that is not a file input of that observation (see
Anchor hashes below). A claim can only cite claims that already exist, so the graph is
acyclic by construction; R1 asserts it all the same.

Anchors, each with the `observation_id` it was read from and an `origin` of
`app`, `third_party` or `unknown`:

| `kind` | Fields |
|---|---|
| `java` | `apk_sha256` (absent only for a raw DEX), `dex`, `dex_sha256`, `class` (the descriptor read in the DEX, `Lcom/x/Y;`), `method` (name and descriptor, `a(Ljava/lang/String;)V`), optional `offset`. Never a deobfuscated or renamed name. |
| `native` | `apk_sha256` (absent only for a raw ELF), `elf`, `elf_sha256`, `arch`, `address` (hex virtual address as Drakkar reports it, load base 0, never rebased), optional `function` |
| `resource` | `apk_sha256`, `entry` |

**Anchor hashes.** The server hashes every file passed to drakkar when it records
an observation (`inputs`). An anchor's outer hash — `apk_sha256` when it is
given, otherwise `dex_sha256` of a raw DEX or `elf_sha256` of a raw ELF — must be
one of the input hashes of the observation it names; otherwise the claim is
refused, and the violation gives the field, its value, the observation and every
input hash. An observation with no hashed file input — a call on a directory, or
with no file in its argv — cannot carry an anchor: cite an observation of a
single sample. The hash of a DEX or ELF inside an APK cannot be checked this way,
since only the APK was hashed; it is kept as declared. Every anchor read back
carries `hashes_verified`, computed on reading and never stored: the names of its
`apk_sha256`, `dex_sha256` and `elf_sha256` fields whose value is an input hash of
its observation — the outer hash, plus an inner one only if that file happened
to be an input too.

A claim is never edited. `trace_retract` records a claim of kind `retraction`
whose text is the reason; the withdrawn claim takes the status `retracted` in
the UI and both exports. A retraction cannot be retracted, and a claim is
retracted at most once.

### Graph checks

The checks above look at one claim as it is stored. `trace_check`, and
`GET /api/sessions/{id}/check` of the viewer, look at the whole session: its
observations, claims and triples are loaded as relations — `obs(id,
created_at, integrity)`, `claim(id, kind, confidence, status, created_at)`,
`supports`, `derives`, `retracts`, `triple` — the recursive ones, `reach`
over `derives` and the path to an observation, are closed by a semi-naive
fixpoint, and each rule below is evaluated over them. The relations and the
rules are declared in one place, `internal/muninn/check`, each rule next to
its Datalog-style definition. Nothing is written.

| Rule | Severity | Refused by `trace_claim` | Holds when |
|---|---|---|---|
| R1 acyclic | error | yes | no claim reaches itself through `derives_from` |
| R2 grounded | warning | no | every active inference and conclusion reaches at least one observation through `derives_from`, then `supports` |
| R3 no fact from hypothesis | error | yes | a fact never cites a hypothesis in `derives_from` |
| R3b no fact over a hypothesis | warning | no | a fact does not reach a hypothesis through a chain of `derives_from` |
| R3c conclusion beyond hypotheses | warning | no | an active conclusion that builds on a hypothesis also has a path to an observation that passes through no hypothesis |
| R4 retracted dependency | warning | no | no active claim derives, directly or through other claims, from a retracted claim |
| R5 time order | error | yes | a claim cites in `supports` and `derives_from` only observations and claims created before it |
| R6 confidence | warning | no | an active inference or conclusion of confidence `high` rests on an observation or on a claim of confidence `medium` or `high`, not only on claims of confidence `low` or not assessed |
| R7 functional triples | warning | no | two active claims never give different objects to one subject with a functional predicate: `first_version_with`, `last_version_with`, `hosted_on`, `signed_by` |
| R8 integrity | warning | no | no active claim cites in `supports` an observation whose `envelope.json` is missing or no longer matches its recorded SHA-256 |

Active means status `active`; retractions are exempt from R2, R3 and R6. A
fact citing a hypothesis is refused since this rule exists; one stored before
is never rewritten, and `trace_check` reports it. With the store's own clock,
R5 only catches clock skew and imported data. The functional predicates are
one Go slice, `check.FunctionalPredicates`. R8 hashes each `envelope.json`
again, as the viewer does for an observation's `integrity`.

Each violation gives `rule`, `severity`, `message`, the `claims` and
`observations` involved and the `witness`, every id whole; `witness_is` says
how to read it: `path` (each id cites the next), `cycle` (a path back to its
start), `reached` (the claims reached without meeting an observation, for
R2), `bases` (the claim's direct bases, for R6) or `claims` (the two claims in
conflict, for R7). The answer carries `session_id`, `counts` (`errors`,
`warnings`, and `by_rule`, one row per rule with its severity and count), the
`total`, and the violations, errors first; `trace_check` cuts them at
`max_rows` and says so in `note`, the counts staying exact, while the route
returns them all.

A warning is not a fault in itself: an open hypothesis is legitimate, and a
warning says where the reasoning rests on one, or on something weak or
withdrawn. An error is a broken record. Call `trace_check` before
`trace_session_close` and before an export meant for another agent.

### Tools

| Tool | |
|---|---|
| `trace_session_start {title}` | opens a session and makes it this process's current one, closing this process's previous one; answers with `session_id`, `title` and `owner_label` |
| `trace_session_resume {session, force?}` | makes an open session this process's current one, after a restart or for a session created before owners; `force` takes over a session held by another process |
| `trace_session_close {}` | closes this process's current session |
| `trace_claim {text, kind, confidence?, supports[], derives_from[], anchors[], triples[]}` | records a claim, or refuses it with every violation |
| `trace_retract {claim_id, reason}` | records the retraction of a claim |
| `trace_export {session?}` | writes `export-<session_id>.json` next to the Muninn database; answers with the path and the counts |
| `trace_export_annotations {session?}` | writes `annotations-<session_id>.json` next to the Muninn database; answers with the path and the counts |
| `trace_check {session?, max_rows?}` | evaluates the [graph checks](#graph-checks) over a session; answers with the counts per rule and severity and the violations, read only |

`session` omitted means this process's current session. Any session can be
exported or checked, whoever holds it. `session_id` is still accepted as an alias of
`session`, as some MCP clients drop an argument of that name before it reaches
the server; given both, they must name the same session. Answers and exports
keep the field name `session_id`.

### Command line and HTTP

```sh
drakkar-muninn sessions    -db /abs/muninn.db
drakkar-muninn export      -db /abs/muninn.db -session <id> [-o export.json]
drakkar-muninn annotations -db /abs/muninn.db -session <id> [-o annotations.json]
```

These run without starting the server, print to stdout unless `-o` is given,
and use the same export code as the `trace_*` tools.

| Route | |
|---|---|
| `GET /api/sessions` | every session with its counts and `owner_label` |
| `GET /api/sessions/{id}/graph` | `observations`, `claims`, `edges` (`from`, `to`, `type`: `supports`, `derives` or `retracts`), `anchors`, `triples` |
| `GET /api/sessions/{id}/export` | the full export |
| `GET /api/sessions/{id}/annotations` | the annotations export |
| `GET /api/sessions/{id}/check` | the [graph checks](#graph-checks), as `trace_check` answers them, with every violation |
| `GET /api/observations/{id}` | the observation and its `envelope.json`, read from `out_dir`, with `integrity`: `ok`, `missing` (the file is gone) or `mismatch` (its SHA-256 is no longer the recorded one) |

JSON only, errors as `{"error": "…"}`, and no route writes. `/` serves the UI,
embedded in the binary with no external resource: the session list, with the
`owner_label` of each session and every open one marked active, the claim
graph in layers (observations at the bottom, claims above by depth, conclusions
on top), the details of a claim or observation on click, a filterable table of
triples, a Checks tab listing the violations of the [graph checks](#graph-checks)
grouped by rule, and a legend of every kind, edge, status, integrity, origin
value and rule. Clicking a violation selects its first claim and outlines every
node it names in the graph and the timeline; a node named by an error carries
a red badge, one named only by warnings an amber badge.

The UI only ever sends `GET` requests, to the routes above; the API has no
WebSocket or server-sent events. It refreshes in two ways:

- **Live**, the header switch, on by default; its state is remembered by the
  browser. Every 2 s, while the tab is visible, the page asks
  `GET /api/sessions`. It redraws the session list only when an `id`, a count,
  `closed_at` or `owner_label` changed, and reloads the selected session's
  graph only when that session's counts changed. The selected session, tab,
  triple filter,
  selected node and its details, and the scroll positions of the graph and the
  table are kept. New claims and observations are highlighted for about 3 s.
  The header shows `Live · updated hh:mm:ss`; on an error the message goes to
  the status line and the page retries after 4, 8, 16 then 30 s at most.
- **Refresh**, the button, which reloads everything once, Live or not.

The session list can be resized by its handle and the Details pane folded; both
are remembered by the browser too. The graph zooms with the wheel and pans by
dragging; Recenter fits it back. An id or hash is shortened on screen only:
its Copy button always copies it whole.

### Exports

- **Full export**, `drakkar-muninn-export` version 1, for a verifying agent:
  `session`, `generator`, `observations` with their `inputs`, `claims` with
  `supports`, `derives_from` and `status`, `anchors` with `hashes_verified`,
  `triples`. Each list is ordered by `created_at`, then `id`.
- **Annotations export**, `drakkar-muninn-annotations` version 1, for plugins of
  third-party tools: deduplicated `targets` and one annotation per (claim,
  anchor), leaving out retractions and claims without anchor. Every field, the
  address rebasing rule, Java matching and the `retracted` status are defined
  in [docs/annotations-format.md](docs/annotations-format.md).

Both carry the same `generator`:

```json
"generator": {
  "server_versions": ["0.17.6"],
  "drakkar_versions": ["drakkar 0.9.0"],
  "exported_by": { "name": "drakkar-muninn", "version": "0.17.6" }
}
```

`server_versions` and `drakkar_versions` are the distinct mcp-drakkar and
Drakkar versions that recorded the session's observations, sorted, `[]` when
there is none. `exported_by` is the program that wrote the document —
`mcp-drakkar` for `trace_export` and `trace_export_annotations`,
`drakkar-muninn` for its command line and API — with its version, which may
differ from the versions that recorded the session.

### What it proves, and what it does not

Muninn proves provenance: every claim it holds is tied to identified Drakkar
outputs — which tool, the exact argv, the Drakkar and server versions, the
SHA-256 of each input file, of `envelope.json` and of the report — so each
observation can be replayed and its output compared, and each claim followed
back to them. It shows when an envelope has changed or disappeared since. An
anchor is tied to the file actually passed to drakkar in the observation it
names — its outer hash is one the server took of that call's inputs — not only
to the observation.

It does not prove that an interpretation is right. A claim citing an observation
says the claim rests on it, not that the observation supports it; Muninn
does not check that a cited output contains an anchored location, nor the hash
of a DEX or ELF inside an APK, nor that an inference follows. That is the verifier's job, and the full export is what it
reads.

## Design rules

- **Typed paths, never a command string.** `exec.Command` with separate
  arguments. No shell interpolation, no `sh -c`, anywhere.
- **Whole hashes.** Every SHA-256 is whole, in output, summaries and error
  messages alike. A truncated hash passed as a filter is refused, not forwarded,
  and the offending value is echoed in full: a silently accepted prefix is how a
  filter comes back empty and gets read as the absence of the asset.
- **No duplicated defaults.** Where Drakkar has a default, the flag is omitted and
  Drakkar decides. The parameters are nil-able and the descriptions do not restate
  the value either — a number copied into a description drifts just as surely as
  one copied into the code. `drakkar_legend` is where the values live.
- **Bounded timeouts and bounded output.** Per class of mode, overridable per
  call. On a timeout the child is killed and whatever it had already written is
  still returned: discarding partial output is how a killed scan reads as a clean
  one.
- **One invocation, one representation.** `--format both` is never used. That also
  sidesteps [drakkar#9](https://github.com/sebdraven/drakkar/issues/9), where
  `--diff-explain` mixes the two streams on stdout.
- **`--out` is always passed explicitly.** Drakkar defaults it to `./reports`,
  relative to the working directory — which for a server started by an MCP client
  is arbitrary. This is the one place a Drakkar default is deliberately overridden,
  because it is a boundary and not a setting.

`--color` is *not* passed: `auto` already emits no ANSI when stdout is not a
terminal, and it never is here. One fewer duplicated default.

## What is deliberately not exposed

- **`--enrich`.** Not because it is redundant — `mcp-virustotal` and `mcp-koodous`
  do unit lookups, while `--enrich` does bulk enrichment with a response cache and
  per-service rate limiting, which is a different function and not available
  elsewhere. It is a capability given up on purpose, so that this server never has
  to hold `VT_API_KEY` or `KOODOUS_TOKEN`. The child environment is built
  explicitly — `PATH`, `HOME`, `TMPDIR`, `RUST_LOG` — rather than inherited, so no
  token reaches Drakkar through it even if one is set here.
- **`--assets-hash-file`, `--assets-hash-exclude-file` and
  `--dart-calibrate-file`.** The hashes and the calibration witnesses pass inline
  instead, which keeps them visible in the `argv` the envelope reports rather
  than hidden behind a file path.
- **`--rules`.** Pointing the engine at a different rule directory is a
  bench-configuration decision, not a per-measurement one.
- **`--matrix-top`.** It truncates the text ranking only; the JSON report carries
  every pair regardless. Exposing it would imply a bound on the answer that it
  does not place.

`drakkar_scan` and `drakkar_bundle` are the two tools that reach the network: the
rule engine loads the MITRE catalogue, and a first call after a cache miss
downloads it.

## What is deliberately not exposed

- **`--enrich`.** Not because it is redundant — `mcp-virustotal` and `mcp-koodous`
  do unit lookups, while `--enrich` does bulk enrichment with a response cache and
  per-service rate limiting, which is a different function and not available
  elsewhere. It is a capability given up on purpose, so that this server never has
  to hold `VT_API_KEY` or `KOODOUS_TOKEN`. The child environment is built
  explicitly — `PATH`, `HOME`, `TMPDIR`, `RUST_LOG` — rather than inherited, so no
  token reaches Drakkar through it even if one is set here.
- **`--assets-hash-file`, `--assets-hash-exclude-file` and
  `--dart-calibrate-file`.** The hashes and the calibration witnesses pass inline
  instead, which keeps them visible in the `argv` the envelope reports rather
  than hidden behind a file path.
- **`--rules`.** Pointing the engine at a different rule directory is a
  bench-configuration decision, not a per-measurement one.
- **`--matrix-top`.** It truncates the text ranking only; the JSON report carries
  every pair regardless. Exposing it would imply a bound on the answer that it
  does not place.

`drakkar_scan` and `drakkar_bundle` are the two tools that reach the network: the
rule engine loads the MITRE catalogue, and a first call after a cache miss
downloads it.

## Layout and tests

```
cmd/mcp-drakkar/      the -version flag, startup diagnostics, stdio transport
cmd/drakkar-muninn/   the read-only viewer of Muninn, the reasoning record: UI
                      and API on loopback, exports
internal/drakkar/     the flag whitelist, the argv builder, the runner, the stderr
                      marker parser, the TSV parsers
internal/service/     one mode to one answer: output directory, head/tail split,
                      declared truncation, background jobs, report writing,
                      Muninn observations
internal/mcptools/    the tools, their descriptions and the server instructions;
                      trace.go holds the trace_* tools
internal/muninn/      Muninn: SQLite schema, validation, reads, exports; ui/ is
                      the embedded web page
internal/version/     what the server declares about itself
```

**By default, no test invokes a real `drakkar`.** The whitelist is tested on the argv it produces,
the TSV parsers on fixtures, the head/tail split on decoded reports, the refusals
against a stub `drakkar` script, the output directory on a temporary directory,
and the tool registration over an in-memory MCP transport. So CI needs no Rust
toolchain, no samples, and no macOS.

For opt-in compatibility checks, use the Drakkar binary identified
by `drakkar tested` above, then run:

```sh
DRAKKAR_COMPAT_BIN=/absolute/path/to/drakkar go test ./internal/drakkar ./internal/service -run TestCompatibility -v -count=1
```

These tests check that every whitelisted flag appears in the CLI help, verify
the reported version, and run the real native slice and async-graph tools on a
generated AArch64 ELF. They assert both aliased and exact sources, alias notes,
fragment edge lifting and retention of standalone function edges. Native state
checks compare runs with and without `state`, retain the initial memory source,
verify `state`, `sources_state`, write provenance in `state_stores`, and
the `state_depth` source and note when a third hop is not taken. They also
run callgraph on a generated empty DEX and check the missing-target JSON,
head/tail split and explanatory note. No corpus,
network analysis, installation or Rust build is performed by the tests.
The normal suite separately covers `alias_depth`, truncation and report parsing
with fixtures. This is targeted native compatibility validation, not an
end-to-end run of every APK analysis mode.

## Releases

Tag `vX.Y.Z`. The workflow refuses a tag that disagrees with `Version` in
`internal/version/version.go` — which is why that constant is declared in the
source rather than injected at link time: a version that only ever comes from
`-ldflags` can never disagree with the tag. Only the commit is injected;
`DrakkarTested` is a constant too, and the target and Go version come from the
runtime, so the release workflow never restates a value that lives in the code.

One leg per target builds and uploads its own binaries, `mcp-drakkar` and
`drakkar-muninn`, both `CGO_ENABLED=0` with the same ldflags, and one checksums
file with a line per binary;
`darwin/arm64` is built natively rather than cross-compiled. No Docker, no
published `go install` path.

## CI

`gofmt -l`, `go vet`, `go test -race`, `go build`, and `zizmor` over
`.github/workflows/`. Go is pinned to the patch, not `stable`, so two runs three
months apart are comparable. Every action is pinned by commit SHA.

zizmor is installed from the project's own precompiled archive, its checksum
pinned here and checked, then `gh attestation verify` binds that archive to
zizmor's own release workflow — the checksum covers a swapped or corrupted
download, the attestation covers their build. No dependency is installed and no
third-party action is used; `gh` and `curl` are already on the runner.

It starts **advisory**: `--no-exit-codes` makes zizmor exit 0 even with findings,
so the job is green on purpose rather than through a `continue-on-error` that is
easy to forget to remove. Turning it blocking is deleting one flag. Its report goes
to the job summary, not just the logs.

## Git hooks

`.githooks/pre-commit` and `.githooks/pre-push` run the lint steps of
`ci.yml` as they stand there: `gofmt -l ./cmd ./internal`, then `go vet ./...`.
Enable them once per clone:

```
git config core.hooksPath .githooks
```

When gofmt fails, run `gofmt -w .` and commit again.

## Related

- [Drakkar](https://github.com/sebdraven/drakkar) — the analysis engine this
  server exposes.

## Acknowledgements

This work is part of the DEFMAL project, funded by the French National
Research Agency (ANR) under France 2030, reference ANR-22-PECY-0007.

## Licence

MIT. See [LICENSE.md](LICENSE.md).
