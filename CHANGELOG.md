# Changelog

## [Unreleased]

## [0.23.0]

### Added

- Muninn graph checker, `internal/muninn/check`: a session's observations,
  claims and triples are loaded as relations, `reach` over `derives_from` and
  the path to an observation are closed by a semi-naive fixpoint, and ten
  rules are evaluated over them: R1 acyclic, R2 grounded, R3 no fact from a
  hypothesis, R3b no fact over a hypothesis, R3c a conclusion beyond
  hypotheses, R4 retracted dependency, R5 time order, R6 confidence, R7
  functional triples (`first_version_with`, `last_version_with`, `hosted_on`,
  `signed_by`) and R8 envelope integrity. Each violation carries its rule,
  severity (`error` or `warning`), a message, the claims and observations
  involved and the witness chain, every id whole.
- `trace_check {session?, max_rows?}`: the checks of any session, read only,
  this connection's current one by default, `session_id` accepted as an alias.
  It answers with the counts per rule and severity and the violations, errors
  first, cut at `max_rows` with the exact totals in a note. The server
  instructions ask to call it before `trace_session_close` and before an
  export meant for another agent.
- `drakkar-muninn`: `GET /api/sessions/{id}/check` answers as `trace_check`,
  with every violation. A Checks tab lists them grouped by rule; clicking one
  selects and outlines its claims in the graph and the timeline, a node named
  by an error carries a red badge and one named only by warnings an amber
  badge, and the legend states each rule.
- `drakkar-muninn`: a Run check button on the Checks tab, or the key R there,
  asks `GET /api/sessions/{id}/check` again for the selected session alone,
  without waiting for Live to see its counts change, and redraws the list,
  the tab count and the node badges; since every `envelope.json` is hashed
  again, R8 can change while no claim does. The time of the last check is
  shown next to it, whatever started it. The button is disabled during a
  replay.

### Changed

- `trace_claim` refuses a fact that cites a hypothesis in `derives_from` (R3),
  a claim citing an observation or claim created after it (R5), which only
  clock skew or imported data can produce, and a derivation that would close
  a cycle (R1), which a fresh claim cannot do and is asserted anyway. Claims
  stored before are not rewritten; `trace_check` reports them.

### Fixed

- The export ordering test freezes time before recording its observation and
  advances it explicitly for the final claim, preserving its ordering checks
  while respecting R5 chronology.

## [0.22.0]

### Added

- `drakkar_native_slice` takes `state`, 1 to 4 registers among `x0`..`x7`,
  passed as `--native-slice-state=<reg>[,<reg>…]`: the memory they point to at
  function entry persists from one call to the next (an async task's state),
  so a zone based on one of them is also sought from each write of the
  function covering it. A register outside `x0`..`x7`, or a fifth distinct
  one, is refused before Drakkar runs. Each query in the head carries `state`
  (empty without the option) and `sources_state` when Drakkar renders it; a
  source keeps `state_stores` as is. A note gives, per query, the number of
  sources carrying `state_stores`, and another names each `unknown` source
  with reason `state_depth`. The option needs Drakkar 0.13.0 or later; an
  older one refuses it, and its message comes back verbatim in `errors` and in
  the notes.

### Compatibility

- Validated against the official Drakkar 0.13.0 macOS ARM64 binary, commit
  `68582f9478fe76eafe008a76e27c3e282be82969`, SHA-256
  `1289454b0a6e52e1f4a44b559b764b16cb1bff1a724c1fe41fb9be81c1e1b11d`.
  Opt-in real tests cover all whitelisted flags, native stack aliases,
  async-graph fragment edges, an empty-DEX missing callgraph target, and native
  state writes with their initial source, provenance and depth limit. They do
  not validate all APK modes or jump-table traversal.

## [0.21.1]

### Fixed

- `trace_session_resume`, `trace_export` and `trace_export_annotations` take
  the session id in `session`. Some MCP clients drop an argument named
  `session_id` before it reaches the server, so `trace_session_resume` answered
  `missing properties: ["session_id"]` and an open session could no longer be
  resumed after a restart, while both exports silently fell back to the current
  session. `session_id` is still accepted as an alias; given both, they must
  name the same session. No property of these three tools is required in their
  input schema any more. Answers and exports keep the field name `session_id`.
