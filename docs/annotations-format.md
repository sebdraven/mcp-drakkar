<<<<<<< Updated upstream
# drakkar-ledger annotations format, version 1

The annotations export carries the claims of one reasoning-ledger session that
point at a location in a sample, so that a plugin for a disassembler, a
decompiler or any other tool can show them where they belong. It depends on no
tool: every location is given in terms of the sample itself — SHA-256 of the
file, descriptors as they are written in the DEX, virtual addresses as they are
in the ELF — never in terms of one tool's database.

It is produced by `trace_export_annotations` (written next to the ledger file as
`annotations-<session_id>.json`), by `drakkar-ledger annotations -db … -session …`,
and by `GET /api/sessions/{id}/annotations`. The three run the same code and give
the same document.

The full export (`drakkar-ledger-export`) is the one to read to verify a claim:
it has every observation, every claim, including those without anchor and the
retractions, and the hashes of every input. This format is the subset a plugin
needs.

## Document

```json
{
  "format": "drakkar-ledger-annotations",
  "format_version": 1,
  "session": { "id": "…", "title": "…", "created_at": "…" },
  "generator": {
    "server_versions": ["0.17.6"],
    "drakkar_versions": ["drakkar 0.9.0"],
    "exported_by": { "name": "drakkar-ledger", "version": "0.17.6" }
  },
  "image_base_assumed": "0x0",
  "targets": [ … ],
  "annotations": [ … ]
}
```

| Field | Meaning |
|---|---|
| `format` | always `drakkar-ledger-annotations` |
| `format_version` | `1`. A reader refuses a version it does not know. |
| `session.id` | UUID v4 of the ledger session |
| `session.title` | the title given to `trace_session_start` |
| `session.created_at` | UTC, `YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`, fixed width |
| `generator.server_versions` | every distinct mcp-drakkar version that recorded the session's observations, sorted; `[]` when there is none |
| `generator.drakkar_versions` | every distinct `drakkar --version` seen in the session's observations, sorted; `[]` when there is none |
| `generator.exported_by.name` | the program that wrote the document: `mcp-drakkar` (`trace_export_annotations`) or `drakkar-ledger` (its command line and API) |
| `generator.exported_by.version` | that program's version. It says nothing about the observations, which `server_versions` describes. |
| `image_base_assumed` | always `"0x0"`: the base every native `address` and `function` is relative to (see below) |
| `targets` | the files the annotations are about, deduplicated |
| `annotations` | one entry per (claim, anchor) |

Every SHA-256 in the document is whole: 64 lowercase hexadecimal characters.
Times are UTC in the fixed-width form above, so that their text order is their
time order.

## Targets

```json
{ "kind": "elf", "sha256": "…", "path_in_apk": "lib/arm64-v8a/libfoo.so", "arch": "arm64-v8a" }
```

| Field | Meaning |
|---|---|
| `kind` | `apk`, `dex` or `elf` |
| `sha256` | SHA-256 of the file: the APK; the DEX entry, decompressed; the ELF, as stored in the APK or as the raw file |
| `path_in_apk` | `dex` and `elf` inside an APK: the entry name. Absent for an APK, and for an ELF analysed as a raw file. |
| `arch` | `elf` only: the architecture as the anchor gives it |

A target is listed once per distinct (`kind`, `sha256`, `path_in_apk`, `arch`).
Targets are ordered by `sha256`, then `kind`, `path_in_apk`, `arch`.

A plugin finds the file it has open by its SHA-256, never by its name.

## Annotations

```json
{
  "anchor": { … },
  "claim_id": "…",
  "claim_kind": "fact",
  "text": "JNI_OnLoad registers three natives through RegisterNatives",
  "confidence": "high",
  "status": "active",
  "supports": ["…observation_id…"],
  "derives_from": [],
  "label": "JNI_OnLoad registers three natives through RegisterNatives"
}
```

| Field | Meaning |
|---|---|
| `anchor` | the whole anchor, as below |
| `claim_id` | UUID v4 of the claim |
| `claim_kind` | `fact`, `inference`, `hypothesis` or `conclusion`. Never `retraction`: retractions locate nothing and are left out. |
| `text` | the claim as recorded |
| `confidence` | `low`, `medium` or `high`; absent when not assessed |
| `status` | `active`, or `retracted` (see below) |
| `supports` | ids of the observations the claim cites, in the order given |
| `derives_from` | ids of the earlier claims it builds on, in the order given |
| `label` | `text` on one line, whitespace collapsed, at most 80 characters, cut on a word boundary and ended with `…` when cut. For display only: `text` is the claim. |

A claim with several anchors gives one annotation per anchor, each carrying the
whole claim. A claim without anchor gives none; it stays in the full export.

Annotations are ordered by the SHA-256 of the file the location is in (the DEX
for `java`, the ELF for `native`, the APK for `resource`), then by `anchor.kind`,
then by location — the numeric value of `address` for `native`; `class`, `method`,
then `offset` (absent first) for `java`; `entry` for `resource` — then by
`anchor.created_at`, `claim_id` and `anchor.id`. Two exports of the same session
are identical.

### Anchor

Every anchor has:

| Field | Meaning |
|---|---|
| `id` | UUID v4 of the anchor |
| `claim_id` | the claim it belongs to |
| `created_at` | the claim's creation time |
| `kind` | `java`, `native` or `resource` |
| `observation_id` | the observation the location was read from: the Drakkar call whose output shows it |
| `origin` | `app` (the application's own code or resource), `third_party` (an embedded library or SDK) or `unknown` |
| `hashes_verified` | the names of the anchor's SHA-256 fields — among `apk_sha256`, `dex_sha256` and `elf_sha256` — whose value is the hash of a file passed to Drakkar in the observation, as the server took it when recording the call. Never null; computed when the document is written. See below. |

`kind` = `java`:

| Field | Meaning |
|---|---|
| `apk_sha256` | the APK; absent for a DEX analysed as a raw file |
| `dex` | the DEX entry name in the APK, e.g. `classes2.dex`, or the path of the raw file |
| `dex_sha256` | the DEX entry, decompressed, or the raw DEX |
| `class` | the class descriptor as written in the DEX, e.g. `Lcom/a/b;` |
| `method` | the method name and descriptor as written in the DEX, e.g. `a(Ljava/lang/String;I)V` |
| `offset` | optional: offset of the instruction in the method's bytecode, in the unit Drakkar reports |

`kind` = `native`:

| Field | Meaning |
|---|---|
| `apk_sha256` | the APK; absent for an ELF analysed as a raw file |
| `elf` | the entry name in the APK, or the path of the raw file |
| `elf_sha256` | the ELF |
| `arch` | the architecture |
| `address` | hex virtual address of the location, as Drakkar reports it: load base 0, never rebased |
| `function` | optional: hex virtual address of the start of the enclosing function, same convention |

`kind` = `resource`:

| Field | Meaning |
|---|---|
| `apk_sha256` | the APK |
| `entry` | the entry name in the APK |

Fields that do not belong to the anchor's kind are absent.

## Verified hashes

The ledger refuses an anchor unless its outer hash is the SHA-256 of a file
passed to Drakkar in the observation it names: `apk_sha256` when it is present,
otherwise `dex_sha256` of a raw DEX or `elf_sha256` of a raw ELF. That field is
always in `hashes_verified`. The hash of a DEX or ELF inside an APK cannot be
checked this way, since only the APK was hashed; it appears in
`hashes_verified` only if that file was also passed to Drakkar as an input.

| Anchor | `hashes_verified` |
|---|---|
| `java` in an APK | `["apk_sha256"]` |
| `java`, raw DEX | `["dex_sha256"]` |
| `native` in an APK | `["apk_sha256"]` |
| `native`, raw ELF | `["elf_sha256"]` |
| `resource` | `["apk_sha256"]` |

A plugin can rely on a hash listed in `hashes_verified` to find the file it has
open. It must treat every other hash as declared by whoever wrote the claim, not
as checked.

## Rebasing native addresses

`address` and `function` are virtual addresses in the ELF's own address space,
the one its program headers describe, with the image loaded at 0. That is what
`image_base_assumed: "0x0"` states. A tool that loads the ELF at a base of its
own shows each location at:

```
address in the tool = load base used by the tool + address
```

For example, with a tool that maps the library at `0x100000`, an anchor at
`0x1a2b0` is shown at `0x11a2b0`. A tool that loads the ELF at 0, as many do for
shared objects, uses `address` unchanged. The same rule applies to `function`.

Addresses are never adjusted for a runtime base: none was observed, since
Drakkar does not run the sample.

## Matching Java anchors

A Java anchor is matched on the descriptor and the signature as written in the
DEX: `class` against the class's type descriptor, `method` against the method's
name followed by its descriptor, in the file whose SHA-256 is `dex_sha256`.

Never match on the name a tool displays. A decompiler that deobfuscates or lets
its user rename classes and methods shows names that are not in the DEX, and
that differ from one tool, one version or one user to the next. The anchor
deliberately carries the original names, so a plugin must map the tool's
displayed name back to the original descriptor — most decompilers keep it — and
compare that.

## Retracted claims

A claim is never edited or deleted. When it turns out to be wrong it is
retracted: a later claim of kind `retraction` names it, with the reason as its
text. The retracted claim keeps its annotations, with `status: "retracted"`. A
plugin shows it as withdrawn — struck through, greyed — or hides it, but does
not present it as standing. The retraction itself, with its reason and whatever
it cites, is in the full export.

## What an annotation proves

That the claim was recorded in the session; that it cites at least one recorded
Drakkar observation of that session when its kind requires one; that its anchor
names, as its source, an observation of that session; and that the file named by
each hash in `hashes_verified` is one that observation actually passed to
Drakkar. The ledger does not
||||||| Stash base
=======
# drakkar-muninn annotations format, version 1

The annotations export carries the claims of one session of Muninn, the
reasoning record, that point at a location in a sample, so that a plugin for a
disassembler, a decompiler or any other tool can show them where they belong.
It depends on no tool: every location is given in terms of the sample itself — SHA-256 of the
file, descriptors as they are written in the DEX, virtual addresses as they are
in the ELF — never in terms of one tool's database.

It is produced by `trace_export_annotations` (written next to the Muninn
database as `annotations-<session_id>.json`), by
`drakkar-muninn annotations -db … -session …`, and by `GET /api/sessions/{id}/annotations`. The three run the same code and give
the same document.

The full export (`drakkar-muninn-export`) is the one to read to verify a claim:
it has every observation, every claim, including those without anchor and the
retractions, and the hashes of every input. This format is the subset a plugin
needs.

## Document

```json
{
  "format": "drakkar-muninn-annotations",
  "format_version": 1,
  "session": { "id": "…", "title": "…", "created_at": "…" },
  "generator": {
    "server_versions": ["0.17.6"],
    "drakkar_versions": ["drakkar 0.9.0"],
    "exported_by": { "name": "drakkar-muninn", "version": "0.17.6" }
  },
  "image_base_assumed": "0x0",
  "targets": [ … ],
  "annotations": [ … ]
}
```

| Field | Meaning |
|---|---|
| `format` | always `drakkar-muninn-annotations` |
| `format_version` | `1`. A reader refuses a version it does not know. |
| `session.id` | UUID v4 of the Muninn session |
| `session.title` | the title given to `trace_session_start` |
| `session.created_at` | UTC, `YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`, fixed width |
| `generator.server_versions` | every distinct mcp-drakkar version that recorded the session's observations, sorted; `[]` when there is none |
| `generator.drakkar_versions` | every distinct `drakkar --version` seen in the session's observations, sorted; `[]` when there is none |
| `generator.exported_by.name` | the program that wrote the document: `mcp-drakkar` (`trace_export_annotations`) or `drakkar-muninn` (its command line and API) |
| `generator.exported_by.version` | that program's version. It says nothing about the observations, which `server_versions` describes. |
| `image_base_assumed` | always `"0x0"`: the base every native `address` and `function` is relative to (see below) |
| `targets` | the files the annotations are about, deduplicated |
| `annotations` | one entry per (claim, anchor) |

Every SHA-256 in the document is whole: 64 lowercase hexadecimal characters.
Times are UTC in the fixed-width form above, so that their text order is their
time order.

## Targets

```json
{ "kind": "elf", "sha256": "…", "path_in_apk": "lib/arm64-v8a/libfoo.so", "arch": "arm64-v8a" }
```

| Field | Meaning |
|---|---|
| `kind` | `apk`, `dex` or `elf` |
| `sha256` | SHA-256 of the file: the APK; the DEX entry, decompressed; the ELF, as stored in the APK or as the raw file |
| `path_in_apk` | `dex` and `elf` inside an APK: the entry name. Absent for an APK, and for an ELF analysed as a raw file. |
| `arch` | `elf` only: the architecture as the anchor gives it |

A target is listed once per distinct (`kind`, `sha256`, `path_in_apk`, `arch`).
Targets are ordered by `sha256`, then `kind`, `path_in_apk`, `arch`.

A plugin finds the file it has open by its SHA-256, never by its name.

## Annotations

```json
{
  "anchor": { … },
  "claim_id": "…",
  "claim_kind": "fact",
  "text": "JNI_OnLoad registers three natives through RegisterNatives",
  "confidence": "high",
  "status": "active",
  "supports": ["…observation_id…"],
  "derives_from": [],
  "label": "JNI_OnLoad registers three natives through RegisterNatives"
}
```

| Field | Meaning |
|---|---|
| `anchor` | the whole anchor, as below |
| `claim_id` | UUID v4 of the claim |
| `claim_kind` | `fact`, `inference`, `hypothesis` or `conclusion`. Never `retraction`: retractions locate nothing and are left out. |
| `text` | the claim as recorded |
| `confidence` | `low`, `medium` or `high`; absent when not assessed |
| `status` | `active`, or `retracted` (see below) |
| `supports` | ids of the observations the claim cites, in the order given |
| `derives_from` | ids of the earlier claims it builds on, in the order given |
| `label` | `text` on one line, whitespace collapsed, at most 80 characters, cut on a word boundary and ended with `…` when cut. For display only: `text` is the claim. |

A claim with several anchors gives one annotation per anchor, each carrying the
whole claim. A claim without anchor gives none; it stays in the full export.

Annotations are ordered by the SHA-256 of the file the location is in (the DEX
for `java`, the ELF for `native`, the APK for `resource`), then by `anchor.kind`,
then by location — the numeric value of `address` for `native`; `class`, `method`,
then `offset` (absent first) for `java`; `entry` for `resource` — then by
`anchor.created_at`, `claim_id` and `anchor.id`. Two exports of the same session
are identical.

### Anchor

Every anchor has:

| Field | Meaning |
|---|---|
| `id` | UUID v4 of the anchor |
| `claim_id` | the claim it belongs to |
| `created_at` | the claim's creation time |
| `kind` | `java`, `native` or `resource` |
| `observation_id` | the observation the location was read from: the Drakkar call whose output shows it |
| `origin` | `app` (the application's own code or resource), `third_party` (an embedded library or SDK) or `unknown` |
| `hashes_verified` | the names of the anchor's SHA-256 fields — among `apk_sha256`, `dex_sha256` and `elf_sha256` — whose value is the hash of a file passed to Drakkar in the observation, as the server took it when recording the call. Never null; computed when the document is written. See below. |

`kind` = `java`:

| Field | Meaning |
|---|---|
| `apk_sha256` | the APK; absent for a DEX analysed as a raw file |
| `dex` | the DEX entry name in the APK, e.g. `classes2.dex`, or the path of the raw file |
| `dex_sha256` | the DEX entry, decompressed, or the raw DEX |
| `class` | the class descriptor as written in the DEX, e.g. `Lcom/a/b;` |
| `method` | the method name and descriptor as written in the DEX, e.g. `a(Ljava/lang/String;I)V` |
| `offset` | optional: offset of the instruction in the method's bytecode, in the unit Drakkar reports |

`kind` = `native`:

| Field | Meaning |
|---|---|
| `apk_sha256` | the APK; absent for an ELF analysed as a raw file |
| `elf` | the entry name in the APK, or the path of the raw file |
| `elf_sha256` | the ELF |
| `arch` | the architecture |
| `address` | hex virtual address of the location, as Drakkar reports it: load base 0, never rebased |
| `function` | optional: hex virtual address of the start of the enclosing function, same convention |

`kind` = `resource`:

| Field | Meaning |
|---|---|
| `apk_sha256` | the APK |
| `entry` | the entry name in the APK |

Fields that do not belong to the anchor's kind are absent.

## Verified hashes

Muninn, the reasoning record, refuses an anchor unless its outer hash is the SHA-256 of a file
passed to Drakkar in the observation it names: `apk_sha256` when it is present,
otherwise `dex_sha256` of a raw DEX or `elf_sha256` of a raw ELF. That field is
always in `hashes_verified`. The hash of a DEX or ELF inside an APK cannot be
checked this way, since only the APK was hashed; it appears in
`hashes_verified` only if that file was also passed to Drakkar as an input.

| Anchor | `hashes_verified` |
|---|---|
| `java` in an APK | `["apk_sha256"]` |
| `java`, raw DEX | `["dex_sha256"]` |
| `native` in an APK | `["apk_sha256"]` |
| `native`, raw ELF | `["elf_sha256"]` |
| `resource` | `["apk_sha256"]` |

A plugin can rely on a hash listed in `hashes_verified` to find the file it has
open. It must treat every other hash as declared by whoever wrote the claim, not
as checked.

## Rebasing native addresses

`address` and `function` are virtual addresses in the ELF's own address space,
the one its program headers describe, with the image loaded at 0. That is what
`image_base_assumed: "0x0"` states. A tool that loads the ELF at a base of its
own shows each location at:

```
address in the tool = load base used by the tool + address
```

For example, with a tool that maps the library at `0x100000`, an anchor at
`0x1a2b0` is shown at `0x11a2b0`. A tool that loads the ELF at 0, as many do for
shared objects, uses `address` unchanged. The same rule applies to `function`.

Addresses are never adjusted for a runtime base: none was observed, since
Drakkar does not run the sample.

## Matching Java anchors

A Java anchor is matched on the descriptor and the signature as written in the
DEX: `class` against the class's type descriptor, `method` against the method's
name followed by its descriptor, in the file whose SHA-256 is `dex_sha256`.

Never match on the name a tool displays. A decompiler that deobfuscates or lets
its user rename classes and methods shows names that are not in the DEX, and
that differ from one tool, one version or one user to the next. The anchor
deliberately carries the original names, so a plugin must map the tool's
displayed name back to the original descriptor — most decompilers keep it — and
compare that.

## Retracted claims

A claim is never edited or deleted. When it turns out to be wrong it is
retracted: a later claim of kind `retraction` names it, with the reason as its
text. The retracted claim keeps its annotations, with `status: "retracted"`. A
plugin shows it as withdrawn — struck through, greyed — or hides it, but does
not present it as standing. The retraction itself, with its reason and whatever
it cites, is in the full export.

## What an annotation proves

That the claim was recorded in the session; that it cites at least one recorded
Drakkar observation of that session when its kind requires one; that its anchor
names, as its source, an observation of that session; and that the file named by
each hash in `hashes_verified` is one that observation actually passed to
Drakkar. Muninn, the reasoning record, does not
>>>>>>> Stashed changes
check that the cited output actually contains the location, and nothing here
proves the claim true: that is for whoever replays the observations — their
argv, their hashed inputs, their Drakkar version are in the full export — and
checks the reasoning.
