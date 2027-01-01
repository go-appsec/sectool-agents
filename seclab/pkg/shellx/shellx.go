// Package shellx quotes arguments for the POSIX shells seclab drives
// in-box and on the host. One implementation, so no package grows its
// own quoting rule.
package shellx

import "strings"

// Quote single-quotes s for a POSIX shell, embedding any quote as '\”.
func Quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// QuoteJoin quotes every item and joins the results with spaces.
func QuoteJoin(items []string) string {
	quoted := make([]string, 0, len(items))
	for _, item := range items {
		quoted = append(quoted, Quote(item))
	}
	return strings.Join(quoted, " ")
}
