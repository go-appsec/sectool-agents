package agent

import (
	"strconv"
	"testing"

	"github.com/jentfoo/ajent/llm"
	"github.com/jentfoo/ajent/llm/tokens"
	"github.com/stretchr/testify/assert"
)

func TestCalibration_PerModelIsolation(t *testing.T) {
	// Serial: mutates the model-scoped calibration EMA
	t.Cleanup(resetCalibrationForTest)

	// ratio clamps at calibrationMax
	ObservePromptTokens("model-a", 200, 10)
	assert.InDelta(t, calibrationMax, Calibration("model-a"), 0.001)
	assert.InDelta(t, 1.0, Calibration("model-b"), 0.001)
	assert.InDelta(t, 1.0, Calibration(""), 0.001)
}

func TestObservePromptTokens_NoopOnNonPositive(t *testing.T) {
	// Serial: guards the model-scoped calibration EMA
	t.Cleanup(resetCalibrationForTest)

	ObservePromptTokens("m", 0, 10)
	ObservePromptTokens("m", 10, 0)
	ObservePromptTokens("m", -1, -1)
	assert.InDelta(t, 1.0, Calibration("m"), 0.001)
}

func TestStepTokenPair_MessageOnlyBasis(t *testing.T) {
	t.Parallel()

	// calibration pair excludes fixed request costs
	req := llm.Request{
		System:   llm.BlockList{llm.TextBlock{Text: "system prompt"}},
		Messages: []llm.Message{llm.Text(llm.RoleUser, "hello world hello world")},
		Tools:    []llm.ToolSchema{{Name: "tool", Parameters: []byte(`{"type":"object"}`)}},
	}
	bill := tokens.EstimatePrepared(req)
	predicted, reported := stepTokenPair(req, bill)
	assert.Equal(t, tokens.EstimateMessages(req.Messages), predicted)
	assert.Equal(t, tokens.EstimateMessages(req.Messages), reported)
	assert.Less(t, predicted, bill) // fixed costs appear only in bill

	// small reported count clamps to zero
	predicted, reported = stepTokenPair(req, 1)
	assert.Positive(t, predicted)
	assert.Zero(t, reported)
}

func TestRawMessageTokens_ToolCallFramingCounted(t *testing.T) {
	t.Parallel()

	// ten short calls would each truncate to zero under per-call integer division
	calls := make([]ToolCall, 10)
	for i := range calls {
		calls[i] = ToolCall{ID: strconv.Itoa(i), Function: ToolFunction{Name: "t", Arguments: "{}"}}
	}
	withCalls := Message{Role: RoleAssistant, ToolCalls: calls}
	assert.Greater(t, rawMessageTokens(withCalls), rawMessageTokens(Message{Role: RoleUser, Content: "filler"}))

	// empty assistant turn has zero wire tokens
	assert.Equal(t, 0, rawMessageTokens(Message{Role: RoleAssistant}))
}

func TestEstimateStringTokens_RoundsPartialToken(t *testing.T) {
	t.Parallel()

	assert.Equal(t, 1, EstimateStringTokens("abcd"))
	assert.Equal(t, 0, EstimateStringTokens("a"))
	assert.Equal(t, 0, EstimateStringTokens(""))
}

func TestEstimateTokensForModel_UsesModelBucket(t *testing.T) {
	// Serial: mutates the model-scoped calibration EMA
	t.Cleanup(resetCalibrationForTest)

	// ratio clamps at calibrationMax
	ObservePromptTokens("model-a", 100, 10)

	s := "abcdefgh"
	assert.Equal(t, EstimateStringTokens(s), EstimateStringTokensForModel("", s))
	assert.Greater(t, EstimateStringTokensForModel("model-a", s), EstimateStringTokensForModel("", s))

	m := Message{Role: RoleUser, Content: s}
	assert.Equal(t, EstimateMessageTokens(m), EstimateMessageTokensForModel("", m))
	assert.Greater(t, EstimateMessageTokensForModel("model-a", m), EstimateMessageTokensForModel("", m))
}
