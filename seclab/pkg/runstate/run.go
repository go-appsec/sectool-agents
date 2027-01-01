// Package runstate persists the per-run host-side state: run.json and
// ledger.json. Every write is atomic and private to the user (0600),
// because credentials live in run.json.
package runstate

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/go-appsec/sectool-agents/secagent/util"
)

// File names inside the run directory.
const (
	FileName     = "run.json"
	BaselineName = "baseline.json"
)

// StepStatus is the outcome of one bring-up step.
type StepStatus string

// Step statuses.
const (
	StepOK      StepStatus = "ok"
	StepFailed  StepStatus = "failed"
	StepSkipped StepStatus = "skipped"
)

// StepRecord is one bring-up step outcome.
type StepRecord struct {
	Name    string        `json:"name"`
	Status  StepStatus    `json:"status"`
	Detail  string        `json:"detail,omitempty"`
	Error   string        `json:"error,omitempty"`
	Elapsed time.Duration `json:"elapsed"`
	At      time.Time     `json:"at"`
}

// PublishedMapping is one publish entry resolved end to end: the
// container port, the guest port QEMU forwards to, and the host
// loopback port allocated at boot.
type PublishedMapping struct {
	Service       string `json:"service"`
	ContainerPort int    `json:"container_port"`
	GuestPort     int    `json:"guest_port"`
	HostPort      int    `json:"host_port"`
	Proto         string `json:"protocol,omitempty"`
}

// Run is the live controller state persisted as run.json.
type Run struct {
	dir string `json:"-"`

	RunID       string `json:"run_id"`
	NetworkMode string `json:"network_mode,omitempty"`
	Phase       string `json:"phase,omitempty"`
	LabdefPath  string `json:"labdef_path,omitempty"`

	StartedAt time.Time `json:"started_at,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`

	Versions    map[string]string            `json:"versions,omitempty"`
	Steps       []StepRecord                 `json:"steps,omitempty"`
	Published   []PublishedMapping           `json:"published,omitempty"`
	Credentials map[string]map[string]string `json:"credentials,omitempty"`
	Variant     string                       `json:"variant,omitempty"`
	// Iteration is the testing iteration currently executing, omitted
	// outside the loop.
	Iteration int `json:"iteration,omitempty"`
}

// NewRun returns an empty run bound to dir.
func NewRun(dir string) *Run {
	return &Run{dir: dir}
}

// LoadRun reads run.json from dir.
func LoadRun(dir string) (*Run, error) {
	run := NewRun(dir)
	if err := loadJSON(filepath.Join(dir, FileName), run); err != nil {
		return nil, err
	}
	run.dir = dir
	return run, nil
}

// Dir is the run directory the state is stored in.
func (r *Run) Dir() string {
	return r.dir
}

// Save writes run.json atomically with 0600 permissions.
func (r *Run) Save() error {
	r.UpdatedAt = time.Now()
	return writeFileAtomic(filepath.Join(r.dir, FileName), r, 0o600)
}

// RecordStep appends one step outcome and stamps the update time.
func (r *Run) RecordStep(rec StepRecord) {
	rec.At = time.Now()
	r.Steps = append(r.Steps, rec)
}

// SetCredentials stores one account's parsed credentials.
func (r *Run) SetCredentials(account string, creds map[string]string) {
	if r.Credentials == nil {
		r.Credentials = make(map[string]map[string]string)
	}
	r.Credentials[account] = creds
}

// writeFileAtomic marshals v as JSON and renames it into place.
func writeFileAtomic(path string, v any, perm os.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", filepath.Base(path), err)
	}
	data = append(data, '\n')
	if err := util.WriteFileAtomic(path, data, perm); err != nil {
		return fmt.Errorf("save %s: %w", filepath.Base(path), err)
	}
	return nil
}

func loadJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("load %s: %w", filepath.Base(path), err)
	}
	return nil
}
