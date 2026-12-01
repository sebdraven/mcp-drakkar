// Package version holds what this server declares about itself.
package version

// Version is declared here rather than injected at link time, so that the
// release workflow has something to compare the tag against. A version that
// only ever comes from -ldflags can never disagree with the tag.
const Version = "0.21.1"

// DrakkarTested identifies the official binary used for compatibility checks.
// Its SHA-256 and source commit match the release checksums and build provenance.
//
// A constant here rather than a -ldflags injection for the same reason as
// Version: injecting it would mean the release workflow had to know a value that
// lives in the code.
const DrakkarTested = "0.13.0 (official darwin/arm64 release, sha256 1289454b0a6e52e1f4a44b559b764b16cb1bff1a724c1fe41fb9be81c1e1b11d; commit 68582f9478fe76eafe008a76e27c3e282be82969)"

// Commit is injected at link time by the release workflow.
var Commit = "unknown"
