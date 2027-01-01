package findings

import (
	"strconv"
	"strings"

	"github.com/go-analyze/bulk"

	"github.com/go-appsec/sectool-agents/secagent/util"
)

var httpMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "PATCH": true,
	"DELETE": true, "HEAD": true, "OPTIONS": true,
}

// CanonicalEndpoint returns endpoint lowercased with method prefix and
// query string stripped, and numeric path segments rewritten to :id.
// Slash-only paths canonicalize to "/", keeping the root endpoint distinct
// from the missing-endpoint case.
func CanonicalEndpoint(endpoint string) string {
	if endpoint == "" {
		return ""
	}
	s := strings.TrimSpace(endpoint)
	fields := strings.SplitN(s, " ", 2)
	if len(fields) == 2 && httpMethods[strings.ToUpper(fields[0])] {
		s = fields[1]
	}
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.IndexByte(s, '?'); i >= 0 {
		s = s[:i]
	}
	if s != "" && strings.Trim(s, "/") == "" {
		return "/"
	}
	s = strings.TrimRight(s, "/")

	parts := strings.Split(s, "/")
	for i, p := range parts {
		if _, err := strconv.ParseUint(p, 10, 64); err == nil {
			parts[i] = ":id"
		}
	}
	return strings.Join(parts, "/")
}

// TitlesSimilar reports whether a and b's slugs match exactly, are
// substrings of each other, or share more than half their slug words.
func TitlesSimilar(a, b string) bool {
	sa, sb := util.Slugify(a), util.Slugify(b)
	if sa == "" || sb == "" {
		return false
	}
	if sa == sb || strings.Contains(sa, sb) || strings.Contains(sb, sa) {
		return true
	}
	notEmpty := func(s string) bool { return s != "" }
	wa := bulk.SliceToSet(bulk.SliceFilter(notEmpty, strings.Split(sa, "-")))
	wb := bulk.SliceToSet(bulk.SliceFilter(notEmpty, strings.Split(sb, "-")))
	if len(wa) == 0 || len(wb) == 0 {
		return false
	}
	var overlap int
	for w := range wa {
		if _, ok := wb[w]; ok {
			overlap++
		}
	}
	return float64(overlap)/float64(max(len(wa), len(wb))) > 0.5
}

// MatchTier reports which rule matched a pending candidate to a filed finding.
type MatchTier int

const (
	MatchNone MatchTier = iota
	// MatchTitleAndEndpoint is title similar AND endpoint canonical-equal.
	MatchTitleAndEndpoint
	// MatchEndpointOnly is same canonical endpoint, titles diverge.
	MatchEndpointOnly
	// MatchTitleOnly is similar title, endpoints diverge or one is missing.
	MatchTitleOnly
)

// String returns a short label for logging.
func (t MatchTier) String() string {
	switch t {
	case MatchTitleAndEndpoint:
		return "title+endpoint"
	case MatchEndpointOnly:
		return "endpoint-only"
	case MatchTitleOnly:
		return "title-only"
	}
	return "none"
}

// Terminal reports whether the tier is unambiguous enough to resolve a
// pending candidate to verified without explicit supersedes links.
func (t MatchTier) Terminal() bool {
	return t == MatchTitleAndEndpoint
}

// MatchPendingCandidatesTiered returns the first non-empty match of pending
// candidates to filed using progressively looser rules: title+endpoint,
// endpoint-only, then title-only. Returns (nil, MatchNone) when no tier matches.
func MatchPendingCandidatesTiered(filed FindingFiled, pending []FindingCandidate) ([]string, MatchTier) {
	if filed.Title == "" && filed.Endpoint == "" {
		return nil, MatchNone
	}
	filedEP := CanonicalEndpoint(filed.Endpoint)

	if filedEP != "" && filed.Title != "" {
		var out []string
		for _, c := range pending {
			if CanonicalEndpoint(c.Endpoint) == filedEP && TitlesSimilar(c.Title, filed.Title) {
				out = append(out, c.CandidateID)
			}
		}
		if len(out) > 0 {
			return out, MatchTitleAndEndpoint
		}
	}

	if filedEP != "" {
		var out []string
		for _, c := range pending {
			if CanonicalEndpoint(c.Endpoint) == filedEP {
				out = append(out, c.CandidateID)
			}
		}
		if len(out) > 0 {
			return out, MatchEndpointOnly
		}
	}

	if filed.Title != "" {
		var out []string
		for _, c := range pending {
			if TitlesSimilar(c.Title, filed.Title) {
				out = append(out, c.CandidateID)
			}
		}
		if len(out) > 0 {
			return out, MatchTitleOnly
		}
	}

	return nil, MatchNone
}
