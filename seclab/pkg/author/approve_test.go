package author

import (
	"bytes"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNewApprover(t *testing.T) {
	t.Parallel()

	t.Run("default denies on non-terminal", func(t *testing.T) {
		var mu sync.Mutex
		var out bytes.Buffer
		a := NewApprover(&out, &sliceLines{}, false, false, "", &mu)
		assert.False(t, a.Approve("ls"))
		assert.Contains(t, out.String(), "no terminal")
	})

	t.Run("disable refused without trust", func(t *testing.T) {
		var mu sync.Mutex
		var out bytes.Buffer
		a := NewApprover(&out, &sliceLines{}, false, false, "", &mu)
		a.SetEnabled(false)
		assert.Contains(t, out.String(), "approvals stay on")
		assert.Contains(t, out.String(), "--i-trust-author-commands")
	})

	t.Run("disable allowed with trust", func(t *testing.T) {
		var mu sync.Mutex
		var out bytes.Buffer
		a := NewApprover(&out, &sliceLines{}, false, true, "", &mu)
		a.SetEnabled(false)
		assert.True(t, a.Approve("ls"))
		assert.Contains(t, out.String(), "approvals off")
	})

	t.Run("reenable", func(t *testing.T) {
		var mu sync.Mutex
		var out bytes.Buffer
		a := NewApprover(&out, &sliceLines{}, false, true, "", &mu)
		a.SetEnabled(false)
		a.SetEnabled(true)
		assert.False(t, a.Approve("ls"))
		assert.Contains(t, out.String(), "no terminal")
	})
}

func TestApproverApprove(t *testing.T) {
	t.Parallel()

	t.Run("disabled gate allows", func(t *testing.T) {
		var mu sync.Mutex
		a := NewApprover(&bytes.Buffer{}, &sliceLines{}, false, true, "", &mu)
		a.SetEnabled(false)
		assert.True(t, a.Approve("ls"))
	})

	t.Run("default denies on non-terminal", func(t *testing.T) {
		var mu sync.Mutex
		var out bytes.Buffer
		a := NewApprover(&out, &sliceLines{}, false, false, "", &mu)
		assert.False(t, a.Approve("rm -rf /"))
		assert.Contains(t, out.String(), "no terminal")
	})

	t.Run("prompt accepts yes", func(t *testing.T) {
		var mu sync.Mutex
		var out bytes.Buffer
		a := NewApprover(&out, &sliceLines{lines: []string{"y"}}, true, false, "/lab", &mu)
		assert.True(t, a.Approve("ls"))
		assert.Contains(t, out.String(), "run (sh -c in /lab): ls")
	})

	t.Run("prompt accepts no", func(t *testing.T) {
		var mu sync.Mutex
		a := NewApprover(&bytes.Buffer{}, &sliceLines{lines: []string{"n"}}, true, false, "", &mu)
		assert.False(t, a.Approve("ls"))
	})

	t.Run("prompt rejects garbage then accepts", func(t *testing.T) {
		var mu sync.Mutex
		a := NewApprover(&bytes.Buffer{}, &sliceLines{lines: []string{"maybe", "Y"}}, true, false, "", &mu)
		assert.True(t, a.Approve("ls"))
	})

	t.Run("prompt denies on EOF", func(t *testing.T) {
		var mu sync.Mutex
		a := NewApprover(&bytes.Buffer{}, &sliceLines{}, true, false, "", &mu)
		assert.False(t, a.Approve("ls"))
	})
}
