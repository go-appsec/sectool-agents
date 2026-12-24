package agent

import (
	"github.com/jentfoo/ajent/llm"
	"github.com/jentfoo/ajent/llm/tokens"
)

// Calibration factor bounds keep outliers from pinning estimates.
const (
	calibrationMin = 0.5
	calibrationMax = 3.0
)

// calibration stores per-model token calibration factors.
var calibration = func() *tokens.Calibrator {
	c := tokens.NewCalibrator()
	c.Min, c.Max = calibrationMin, calibrationMax
	return c
}()

// Calibration returns the learned multiplier for model. Unobserved models default to 1.0.
func Calibration(model string) float64 {
	return calibration.Factor(model)
}

// ObservePromptTokens records real and raw prompt token counts for model.
// Non-positive counts are ignored.
func ObservePromptTokens(model string, real, raw int) {
	calibration.Feed(model, raw, real)
}

// stepTokenPair returns predicted and reported message token counts.
// Reported counts clamp at zero.
func stepTokenPair(req llm.Request, promptTokens int) (predicted, reported int) {
	predicted = tokens.EstimateMessages(req.Messages)
	if reported = promptTokens - tokens.EstimateFixed(req); reported < 0 {
		reported = 0
	}
	return predicted, reported
}

// resetCalibrationForTest restores every model's calibration to its 1.0 seed.
func resetCalibrationForTest() {
	calibration.Restore(nil)
}

// EstimateStringTokens returns the token estimate for s using the default calibration bucket, with
// no per-message overhead. Model-scoped estimation goes through History or EstimateStringTokensForModel.
func EstimateStringTokens(s string) int {
	return EstimateStringTokensForModel("", s)
}

// EstimateStringTokensForModel returns the token estimate for s using model's calibration bucket,
// with no per-message overhead.
func EstimateStringTokensForModel(model, s string) int {
	return int(float64(tokens.EstimateText(s, tokens.KindProse)) * Calibration(model))
}

// EstimateMessageTokens returns the token estimate for m using the default calibration bucket,
// including per-message overhead. Model-scoped estimation goes through History or
// EstimateMessageTokensForModel.
func EstimateMessageTokens(m Message) int {
	return EstimateMessageTokensForModel("", m)
}

// EstimateMessageTokensForModel returns the token estimate for m using model's calibration bucket,
// including per-message overhead.
func EstimateMessageTokensForModel(model string, m Message) int {
	return int(float64(rawMessageTokens(m)) * Calibration(model))
}

// rawMessageTokens returns m's uncalibrated wire token estimate, including
// message overhead and excluding ReasoningContent.
func rawMessageTokens(m Message) int {
	if m.Role == RoleSystem {
		// separate system-message billing shape
		return tokens.EstimateText(padBlank(m.Content), tokens.KindProse)
	}
	lm, ok := toLLMMessage(m)
	if !ok {
		return 0 // empty assistant turns are dropped from the wire
	}
	return tokens.EstimateMessage(lm)
}
