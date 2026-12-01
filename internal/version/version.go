// Package version holds what this server declares about itself.
package version

// Version is declared here rather than injected at link time, so that the
// release workflow has something to compare the tag against. A version that
// only ever comes from -ldflags can never disagree with the tag.
const Version = "0.20.0"

// DrakkarTested identifies the official binary used for compatibility checks.
// Its SHA-256 and source commit match the release checksums and build provenance.
//
// A constant here rather than a -ldflags injection for the same reason as
// Version: injecting it would mean the release workflow had to know a value that
// lives in the code.
const DrakkarTested = "0.12.0 (official darwin/arm64 release, sha256 a00cd89d06b3be381e95709ecbb2eef18c667e70a1543f4af911e3edf9e4b3e5; commit c850135258e84780ad6bdaa7362e43e667aabb24)"

// Commit is injected at link time by the release workflow.
var Commit = "unknown"
