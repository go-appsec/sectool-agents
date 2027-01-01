package evidence

import (
	"os"
	"path/filepath"
	"sync"

	"github.com/go-appsec/sectool-agents/secagent/util"
)

// Writer lays out the run directory's evidence tree and owns every
// host-side evidence write. Streamed content is passed through a
// per-stream redactor when secrets were registered, so a secret split
// across chunks is still caught. Artifacts pulled wholesale via PullFile
// are not redacted (they are lab-declared paths the user chose).
type Writer struct {
	root     string
	redactor *Redactor
	mu       sync.Mutex
	// streams holds one StreamRedactor per appending host file.
	streams map[string]*StreamRedactor
}

// Evidence subdirectories inside the run directory.
const (
	BringupDir       = "evidence/bringup"
	ExecDir          = "evidence/exec"
	ContainerLogsDir = "evidence/container-logs"
	FlowsDir         = "evidence/flows"
	ArtifactsDir     = "evidence/artifacts"
)

// NewWriter creates the evidence tree under the run directory root.
// The redactor starts on the built-in pattern set, independent of known
// secrets; SetSecrets upgrades it.
func NewWriter(root string) (*Writer, error) {
	for _, dir := range []string{BringupDir, ExecDir, ContainerLogsDir, FlowsDir, ArtifactsDir} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			return nil, err
		}
	}
	return &Writer{root: root, redactor: NewRedactor(nil)}, nil
}

// Root is the run directory the evidence tree lives in.
func (w *Writer) Root() string {
	return w.root
}

// SetSecrets rebuilds the redactor with the run's credential values, so
// every later streamed write carries them out of the evidence tree.
// Held partial lines are raw, so open streams switch to the new
// redactor and release them under it.
func (w *Writer) SetSecrets(vals []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.redactor = NewRedactor(vals)
	for _, s := range w.streams {
		s.r = w.redactor
	}
}

// stream returns the redactor for one appending host file, reset when
// the file is rewritten from the start.
func (w *Writer) stream(path string, reset bool) *StreamRedactor {
	if w.streams == nil {
		w.streams = map[string]*StreamRedactor{}
	}
	s, ok := w.streams[path]
	if !ok || reset {
		s = NewStreamRedactor(w.redactor)
		w.streams[path] = s
	}
	return s
}

// FlushStreams releases every stream's held partial line. The poller
// calls it when evidence collection stops so the last bytes land.
func (w *Writer) FlushStreams() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	var first error
	for path, s := range w.streams {
		out := s.Flush()
		if len(out) == 0 {
			continue
		}
		if err := appendFile(path, out); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// redact applies the redactor when one is wired.
func (w *Writer) redact(b []byte) []byte {
	if w.redactor == nil {
		return b
	}
	return w.redactor.Redact(b)
}

// redactStream applies the per-file stream redactor and returns the
// bytes to append now.
func (w *Writer) redactStream(path string, chunk []byte, reset bool) []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.redactor == nil {
		return chunk
	}
	return w.stream(path, reset).Redact(chunk)
}

// StepLog writes one bring-up step transcript to
// evidence/bringup/<step>.log. Each run replays every step, so the log
// is overwritten.
func (w *Writer) StepLog(step string, content []byte) error {
	name, err := ConfinedJoin(BringupDir, step+".log")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(w.root, name), w.redact(content), 0o644)
}

// ExecLog writes one lab_exec record to evidence/exec/<name>.log and
// returns its path relative to the run directory.
func (w *Writer) ExecLog(name string, content []byte) (string, error) {
	rel, err := ConfinedJoin(ExecDir, name+".log")
	if err != nil {
		return "", err
	}
	return filepath.ToSlash(rel), os.WriteFile(filepath.Join(w.root, rel), w.redact(content), 0o644)
}

// AppendContainerLog appends one log chunk to
// evidence/container-logs/<name>.log.
func (w *Writer) AppendContainerLog(name string, chunk []byte) error {
	rel, err := ConfinedJoin(ContainerLogsDir, name+".log")
	if err != nil {
		return err
	}
	path := filepath.Join(w.root, rel)
	return appendFile(path, w.redactStream(path, chunk, false))
}

// FlowChunk appends one incremental chunk of a sectool flow file to
// evidence/flows/<rel>. Truncate restarts the host file when the guest
// file shrank underneath the poller's offset.
func (w *Writer) FlowChunk(rel string, chunk []byte, truncate bool) error {
	path, err := ConfinedJoin(filepath.Join(w.root, FlowsDir), rel)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	out := w.redactStream(path, chunk, truncate)
	if truncate {
		return os.WriteFile(path, out, 0o644)
	}
	return appendFile(path, out)
}

// ArtifactPath maps a guest path under guestRoot onto the confined
// host path under evidence/artifacts, rejecting traversal and host
// symlink components on the way.
func (w *Writer) ArtifactPath(guestRoot, guestPath string) (string, error) {
	rel, err := RelUnderRoot(guestRoot, guestPath)
	if err != nil {
		return "", err
	}
	hostPath, err := ConfinedJoin(filepath.Join(w.root, ArtifactsDir), rel)
	if err != nil {
		return "", err
	}
	if err := RejectHostSymlinks(filepath.Join(w.root, ArtifactsDir), hostPath); err != nil {
		return "", err
	}
	return hostPath, nil
}

func appendFile(path string, chunk []byte) error {
	if len(chunk) == 0 {
		return nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	_, err = f.Write(chunk)
	return err
}

// ReconName is the recon summary file at the run directory root.
const ReconName = "recon.md"

// WriteTopLevel writes a chunk of a top-level evidence file, such as
// the in-box sectool log, at evidence/<name>. Chunks append like the
// flow files do; restart rewrites the host copy when the guest file
// rotated or shrank.
func (w *Writer) WriteTopLevel(name string, content []byte, restart bool) error {
	path, err := ConfinedJoin(filepath.Join(w.root, "evidence"), name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	out := w.redactStream(path, content, restart)
	if restart {
		return os.WriteFile(path, out, 0o644)
	}
	return appendFile(path, out)
}

// WriteRecon persists the white-box recon summary at the run directory root.
func (w *Writer) WriteRecon(markdown string) error {
	return util.WriteFileAtomic(filepath.Join(w.root, ReconName), w.redact([]byte(markdown)), 0o644)
}
