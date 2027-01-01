package author

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
)

func TestAuthorPrompt(t *testing.T) {
	t.Parallel()
	prompt := AuthorPrompt("/home/user/myapp")

	assert.Contains(t, prompt, "/home/user/myapp")
	assert.Contains(t, prompt, "Discovery order")
	assert.Contains(t, prompt, "read_file")
	assert.Contains(t, prompt, "run_command")
	assert.Contains(t, prompt, "write_labdef")
	assert.Contains(t, prompt, "ask_user")
	assert.Contains(t, prompt, "apiVersion: seclab/v1")
	assert.Contains(t, prompt, "# assumed:")
	assert.Contains(t, prompt, "description, examples, vantages, health, accounts, intentional")
	assert.Contains(t, prompt, "NEVER ask")
	assert.Contains(t, prompt, "mode: isolate")
	assert.Contains(t, prompt, "oast:")
	assert.Contains(t, prompt, "write_file")
	assert.Contains(t, prompt, "Network shapes")
	assert.Contains(t, prompt, "path: ..")
	assert.Contains(t, prompt, "caps:")
	assert.Contains(t, prompt, "devices:")
	assert.Contains(t, prompt, "/udp")
}

func TestAuthorPromptSchemaParses(t *testing.T) {
	t.Parallel()
	// the embedded schema example must parse as a valid labdef and leave
	// review topics open on purpose
	prompt := AuthorPrompt("/home/user/myapp")
	start := strings.Index(prompt, "```yaml")
	require.NotEqual(t, -1, start, "no schema block in prompt")
	start += len("```yaml")
	end := strings.Index(prompt[start:], "```")
	require.NotEqual(t, -1, end, "unterminated schema block")

	def, err := labdef.Parse([]byte(prompt[start : start+end]))
	require.NoError(t, err)
	assert.Equal(t, "myapp", def.Name)
	assert.Equal(t, labdef.SourceLocalDir, def.Source.Kind)
	assert.NotEmpty(t, def.ReviewNotes(), "the example leaves review topics open on purpose")
}
