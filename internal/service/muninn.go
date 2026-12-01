package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/sebdraven/mcp-drakkar/internal/muninn"
)

// tracer is this process's hold on Muninn: the owner token of its sessions,
// kept in memory and stored nowhere but in sessions.owner, and the session its
// calls are recorded in now.
type tracer struct {
	owner string
	since time.Time

	mu      sync.Mutex
	session string
}

func newTracer() *tracer {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return &tracer{owner: hex.EncodeToString(b[:]), since: time.Now()}
}

// traceTarget is where a call is recorded, captured when it starts.
type traceTarget struct {
	owner   string
	session string
}

// MuninnOwner is this process's owner token.
func (s *Service) MuninnOwner() string { return s.tracer.owner }

// MuninnOwnerLabel names this process for display beside its sessions.
func (s *Service) MuninnOwnerLabel(client string) string {
	return fmt.Sprintf("%s pid %d %s", client, os.Getpid(), s.tracer.since.UTC().Format(time.RFC3339))
}

// CurrentSession is the session this process's calls are recorded in, "" for none.
func (s *Service) CurrentSession() string {
	s.tracer.mu.Lock()
	defer s.tracer.mu.Unlock()
	return s.tracer.session
}

func (s *Service) SetCurrentSession(id string) {
	s.tracer.mu.Lock()
	s.tracer.session = id
	s.tracer.mu.Unlock()
}

// ClearCurrentSession forgets id, unless another session has replaced it.
func (s *Service) ClearCurrentSession(id string) {
	s.tracer.mu.Lock()
	if s.tracer.session == id {
		s.tracer.session = ""
	}
	s.tracer.mu.Unlock()
}

func (s *Service) traceTarget() traceTarget {
	return traceTarget{owner: s.tracer.owner, session: s.CurrentSession()}
}

// observe records the call as an observation of the session captured when it
// started, once its envelope.json is on disk. It returns "" when Muninn is off,
// when nothing was written, or when the call started with no session.
func (s *Service) observe(ctx context.Context, c *call, t traceTarget, tool, jobID string) (string, error) {
	if s.muninn == nil || c == nil || c.written == nil || t.session == "" {
		return "", nil
	}
	m := c.written.Drakkar
	// A cancelled call still wrote its envelope, and is still an observation.
	return s.muninn.RecordObservation(context.WithoutCancel(ctx), muninn.ObservationInput{
		Owner:          t.owner,
		SessionID:      t.session,
		Tool:           tool,
		JobID:          jobID,
		Argv:           m.Argv,
		DrakkarVersion: m.Version,
		ServerVersion:  m.Server,
		ExitCode:       m.ExitCode,
		Complete:       m.Complete,
		TimedOut:       m.TimedOut,
		Cancelled:      m.Cancelled,
		OutDir:         c.dir,
		ReportPath:     c.written.ReportPath,
		EnvelopePath:   filepath.Join(c.dir, envelopeFile),
	})
}

// observationNote says why a call, or a job, has no observation_id.
func observationNote(err error, what string) string {
	switch {
	case errors.Is(err, muninn.ErrSessionClosed):
		return fmt.Sprintf("Muninn, the reasoning record, did not record this %[1]s: the session it was started in was closed before the %[1]s ended, so it has no observation_id to cite; the %[1]s itself is unaffected", what)
	case errors.Is(err, muninn.ErrNotOwner):
		return fmt.Sprintf("Muninn, the reasoning record, did not record this %[1]s: the session it was started in was taken over by another server process (trace_session_resume with force) before the %[1]s ended, so it has no observation_id to cite; the %[1]s itself is unaffected", what)
	}
	return muninnNote(err)
}

func muninnNote(err error) string {
	return fmt.Sprintf("Muninn, the reasoning record, failed to record this call, so it has no observation_id to cite; the call itself is unaffected: %v", err)
}
