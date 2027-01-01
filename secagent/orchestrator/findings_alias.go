package orchestrator

// The finding writer, candidate pool, dedup pipeline, async merger, and
// flow-ID extraction live in secagent/findings so seclab shares one copy.
// The aliases below keep the orchestrator's existing names.

import "github.com/go-appsec/sectool-agents/secagent/findings"

type (
	AddInput               = findings.AddInput
	AsyncMerger            = findings.AsyncMerger
	CandidateDedupReviewer = findings.CandidateDedupReviewer
	CandidateDedupVerdict  = findings.CandidateDedupVerdict
	CandidateMeta          = findings.CandidateMeta
	CandidatePool          = findings.CandidatePool
	DedupReviewer          = findings.DedupReviewer
	DedupVerdict           = findings.DedupVerdict
	ExecRecord             = findings.ExecRecord
	FindingCandidate       = findings.FindingCandidate
	FindingDigest          = findings.FindingDigest
	FindingFiled           = findings.FindingFiled
	FindingWriter          = findings.FindingWriter
	HarnessContext         = findings.HarnessContext
	LedgerRef              = findings.LedgerRef
	MatchTier              = findings.MatchTier
	OpenAIDedupReviewer    = findings.OpenAIDedupReviewer
	SimilarFinding         = findings.SimilarFinding
)

const (
	CandidateStatusDismissed = findings.CandidateStatusDismissed
	CandidateStatusPending   = findings.CandidateStatusPending
	CandidateStatusVerified  = findings.CandidateStatusVerified
	MatchEndpointOnly        = findings.MatchEndpointOnly
	MatchNone                = findings.MatchNone
	MatchTitleAndEndpoint    = findings.MatchTitleAndEndpoint
	MatchTitleOnly           = findings.MatchTitleOnly
	VerdictDuplicate         = findings.VerdictDuplicate
	VerdictMerge             = findings.VerdictMerge
	VerdictUnique            = findings.VerdictUnique
)

var (
	NewAsyncMerger   = findings.NewAsyncMerger
	NewCandidatePool = findings.NewCandidatePool
	NewFindingWriter = findings.NewFindingWriter
	// newAsyncMerger keeps the orchestrator's internal call sites short.
	newAsyncMerger = findings.NewAsyncMerger
)

var (
	ApplyDedupVerdict            = findings.ApplyDedupVerdict
	CanonicalEndpoint            = findings.CanonicalEndpoint
	ExtractFlowIDs               = findings.ExtractFlowIDs
	MatchPendingCandidatesTiered = findings.MatchPendingCandidatesTiered
	ReviewAndWrite               = findings.ReviewAndWrite
	TitlesSimilar                = findings.TitlesSimilar
)
