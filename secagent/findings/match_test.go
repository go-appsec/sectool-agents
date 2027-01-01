package findings

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCanonicalEndpoint(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		in   string
		out  string
	}{
		{"method_and_numeric_id", "GET /users/123", "/users/:id"},
		{"trailing_slash_and_query", "POST /api/v1/items/?x=1", "/api/v1/items"},
		{"uppercase_path", "/Users/42", "/users/:id"},
		{"root", "/", "/"},
		{"root_multiple_slashes", "///", "/"},
		{"root_with_query", "/?q=1", "/"},
		{"method_root", "GET /", "/"},
		{"trailing_slash_trimmed", "/users/123/", "/users/:id"},
		{"empty", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.out, CanonicalEndpoint(c.in))
		})
	}
}

func TestTitlesSimilar(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		a    string
		b    string
		want bool
	}{
		{"case_insensitive", "Reflected XSS in search", "reflected xss in search", true},
		{"prefix_substring", "Reflected XSS", "Reflected XSS in login flow", true},
		{"different_vulns", "SQL Injection", "Reflected XSS", false},
		{
			"cors_near_duplicate",
			"Wildcard CORS Enables Cross-Origin Token Status Enumeration and Response Leakage",
			"Wildcard CORS Enables Cross-OAuth Response Leakage at Token and Introspection Endpoints",
			true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, TitlesSimilar(c.a, c.b))
		})
	}
}

func TestMatchPendingCandidatesTiered(t *testing.T) {
	t.Parallel()

	pending := []FindingCandidate{
		{CandidateID: "c001", Title: "Standard User Session Cookie Reuse on Admin API", Endpoint: "GET /admin/api/settings"},
	}

	t.Run("title_plus_endpoint_wins_strict", func(t *testing.T) {
		ids, tier := MatchPendingCandidatesTiered(FindingFiled{
			Title:    "Standard User Session Cookie Reuse on Admin API Endpoints",
			Endpoint: "GET /admin/api/settings",
		}, pending)
		assert.Equal(t, []string{"c001"}, ids)
		assert.Equal(t, MatchTitleAndEndpoint, tier)
	})

	t.Run("endpoint_only_when_title_diverged", func(t *testing.T) {
		ids, tier := MatchPendingCandidatesTiered(FindingFiled{
			Title:    "Admin API Endpoints Require JWT Bearer Auth",
			Endpoint: "GET /admin/api/settings",
		}, pending)
		assert.Equal(t, []string{"c001"}, ids)
		assert.Equal(t, MatchEndpointOnly, tier)
	})

	t.Run("title_only_when_endpoint_absent", func(t *testing.T) {
		ids, tier := MatchPendingCandidatesTiered(FindingFiled{
			Title:    "Standard User Session Cookie Reuse on Admin API",
			Endpoint: "",
		}, pending)
		assert.Equal(t, []string{"c001"}, ids)
		assert.Equal(t, MatchTitleOnly, tier)
	})

	t.Run("root_endpoint_eligible_for_endpoint_tiers", func(t *testing.T) {
		rootPending := []FindingCandidate{
			{CandidateID: "c001", Title: "Standard User Session Cookie Reuse on Admin API", Endpoint: "///"},
		}
		ids, tier := MatchPendingCandidatesTiered(FindingFiled{
			Title:    "Standard User Session Cookie Reuse on Admin API",
			Endpoint: "/",
		}, rootPending)
		assert.Equal(t, []string{"c001"}, ids)
		assert.Equal(t, MatchTitleAndEndpoint, tier)

		ids, tier = MatchPendingCandidatesTiered(FindingFiled{
			Title:    "Admin API Endpoints Require JWT Bearer Auth",
			Endpoint: "GET /",
		}, rootPending)
		assert.Equal(t, []string{"c001"}, ids)
		assert.Equal(t, MatchEndpointOnly, tier)
	})

	t.Run("terminal_only_title_endpoint", func(t *testing.T) {
		assert.False(t, MatchNone.Terminal())
		assert.True(t, MatchTitleAndEndpoint.Terminal())
		assert.False(t, MatchEndpointOnly.Terminal())
		assert.False(t, MatchTitleOnly.Terminal())
	})

	t.Run("no_match_returns_none_tier", func(t *testing.T) {
		ids, tier := MatchPendingCandidatesTiered(FindingFiled{
			Title:    "Totally unrelated vulnerability",
			Endpoint: "POST /different/endpoint",
		}, pending)
		assert.Empty(t, ids)
		assert.Equal(t, MatchNone, tier)
	})
}
