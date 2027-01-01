package labdef

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func noteTopics(notes []ReviewNote) []ReviewTopic {
	topics := make([]ReviewTopic, 0, len(notes))
	for _, n := range notes {
		topics = append(topics, n.Topic)
	}
	return topics
}

func TestReviewNotes(t *testing.T) {
	t.Parallel()

	t.Run("minimal flags every topic", func(t *testing.T) {
		notes := validDef().ReviewNotes()
		want := []ReviewTopic{
			ReviewDescription, ReviewExamples, ReviewVantages,
			ReviewHealth, ReviewAccounts, ReviewIntentional,
		}
		assert.Equal(t, want, noteTopics(notes))
	})

	t.Run("complete definition is quiet", func(t *testing.T) {
		def := validDef()
		def.Description = "test app"
		def.Examples = []string{"docs/walkthrough.md"}
		def.Vantages["insider"] = Vantage{Image: "curlimages/curl", Networks: []string{"internal"}}
		def.Health = append(def.Health, HealthGate{
			Name: "login-works", From: "vantage:client", Script: "./scripts/check-login.sh", Timeout: time.Minute,
		})
		def.Accounts = map[string]Account{
			"admin": {Create: AccountCreate{Service: "app", Run: "./scripts/make-admin.sh"}, Tier: "admin"},
		}
		def.Intentional = []Intentional{{
			ID: "debug-flag", Tier: TierBaseline, Description: "APP_DEBUG=true",
			Apply: Apply{Op: "set_env", Service: "app", Env: map[string]string{"APP_DEBUG": "true"}},
		}}
		assert.Empty(t, def.ReviewNotes())
	})

	t.Run("only script gate clears health", func(t *testing.T) {
		def := validDef()
		def.Health = []HealthGate{{
			Name: "login-works", From: "vantage:client", Script: "./scripts/check-login.sh", Timeout: time.Minute,
		}}
		topics := noteTopics(def.ReviewNotes())
		assert.NotContains(t, topics, ReviewHealth)
		assert.Len(t, topics, 5)
	})
}
