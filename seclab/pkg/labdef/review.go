package labdef

import "slices"

// ReviewTopic is a stable key for one review note. The author's
// ask_user gate joins on topics, so the strings are a contract.
type ReviewTopic string

// Review topics: schema-optional choices the testing loop depends on.
const (
	ReviewDescription ReviewTopic = "description"
	ReviewExamples    ReviewTopic = "examples"
	ReviewVantages    ReviewTopic = "vantages"
	ReviewHealth      ReviewTopic = "health"
	ReviewAccounts    ReviewTopic = "accounts"
	ReviewIntentional ReviewTopic = "intentional"
)

// ReviewNote flags a schema-valid choice the testing loop needs the
// author to confirm or fill.
type ReviewNote struct {
	Topic   ReviewTopic
	Message string
}

// ReviewNotes returns the loop-critical gaps Validate does not flag
// because the fields are optional. Informational only, meant for a
// definition that already passed Validate.
func (d *Definition) ReviewNotes() []ReviewNote {
	var notes []ReviewNote
	if d.Description == "" {
		notes = append(notes, ReviewNote{Topic: ReviewDescription, Message: "no description: recon and the lab context block get no app prose"})
	}
	if len(d.Examples) == 0 {
		notes = append(notes, ReviewNote{Topic: ReviewExamples, Message: "no examples: recon gets no recorded flows or walkthroughs"})
	}
	if len(d.Vantages) < 2 {
		notes = append(notes, ReviewNote{Topic: ReviewVantages, Message: "one vantage: every test runs from a single network position"})
	}
	if !hasScriptGate(d.Health) {
		notes = append(notes, ReviewNote{Topic: ReviewHealth, Message: "health is HTTP-only: gates prove a port answers, not that the app works"})
	}
	if len(d.Accounts) == 0 {
		notes = append(notes, ReviewNote{Topic: ReviewAccounts, Message: "no accounts: workers have no personas or credentials for authz testing"})
	}
	if len(d.Intentional) == 0 {
		notes = append(notes, ReviewNote{Topic: ReviewIntentional, Message: "no intentional entries: a deliberate weakness or demo credential would be filed as a finding"})
	}
	return notes
}

// hasScriptGate reports whether any gate exercises app behavior.
func hasScriptGate(gates []HealthGate) bool {
	return slices.ContainsFunc(gates, func(g HealthGate) bool { return g.Script != "" })
}
