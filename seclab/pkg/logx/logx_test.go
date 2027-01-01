package logx

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestWriterLogger(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	log := WriterLogger{Writer: &out}

	log.Log("worker", "spawned", map[string]any{"worker_id": 1, "vantage": "client"})
	log.Log("loop", "shutdown: exiting iteration loop", nil)

	assert.Equal(t, "worker spawned vantage=client worker_id=1\nloop shutdown: exiting iteration loop\n", out.String())
}

func TestEmit(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	Emit(WriterLogger{Writer: &out}, "tag", "kept", nil)
	Emit(nil, "tag", "dropped", nil)

	assert.Equal(t, "tag kept\n", out.String())
}
