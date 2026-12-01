# Changelog

## [Unreleased]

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
