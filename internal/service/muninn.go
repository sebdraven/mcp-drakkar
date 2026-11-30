package service

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/sebdraven/mcp-drakkar/internal/muninn"
)

// observe records the call as an observation once its envelope.json is on
// disk. It returns "" when Muninn is off, when nothing was written, or when
// no session is active.
func (s *Service) observe(ctx context.Context, c *call, tool, jobID string) (string, error) {
	if s.muninn == nil || c == nil || c.written == nil {
		return "", nil
	}
	m := c.written.Drakkar
	// A cancelled call still wrote its envelope, and is still an observation.
	return s.muninn.RecordObservation(context.WithoutCancel(ctx), muninn.ObservationInput{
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

func muninnNote(err error) string {
	return fmt.Sprintf("Muninn, the reasoning record, failed to record this call, so it has no observation_id to cite; the call itself is unaffected: %v", err)
}
