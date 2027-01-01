package shellx

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestQuote(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "''", Quote(""))
	assert.Equal(t, "'plain'", Quote("plain"))
	assert.Equal(t, `'it'\''s'`, Quote("it's"))
	assert.Equal(t, `'$HOME; rm -rf /'`, Quote("$HOME; rm -rf /"))
}

func TestQuoteJoin(t *testing.T) {
	t.Parallel()

	assert.Empty(t, QuoteJoin(nil))
	assert.Equal(t, "'a' 'b c'", QuoteJoin([]string{"a", "b c"}))
}
