// Package version holds what this server declares about itself.
package version

// Version is declared here rather than injected at link time, so that the
// release workflow has something to compare the tag against. A version that
// only ever comes from -ldflags can never disagree with the tag.
const Version = "0.20.0"

// DrakkarTested identifies the binary used for compatibility checks. Its
// SHA-256 distinguishes local builds sharing a version; no source commit is
// claimed without build provenance.
//
// A constant here rather than a -ldflags injection for the same reason as
// Version: injecting it would mean the release workflow had to know a value that
// lives in the code.
const DrakkarTested = "0.11.0 (local build, sha256 3322ebc14263c86da7de7484e2ab7a934d5607a888554dc5814fa5f22bf833b9; build commit unverified)"

// Commit is injected at link time by the release workflow.
var Commit = "unknown"
