# Changelog

## [Unreleased]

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
