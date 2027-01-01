package bringup

import (
	"context"
	"fmt"
)

// stepBuild runs the warm-phase build commands. Each runs
// in /lab/src with a per-step timeout and captured output, and a non-zero
// exit fails the step with the output tail in the error.
func (e *Executor) stepBuild(ctx context.Context, log *stepLog) (string, error) {
	if len(e.Def.Build) == 0 {
		log.printf("no build steps\n")
		return "", errSkipped
	}
	for i, buildStep := range e.Def.Build {
		log.printf("--- build step %d: %s\n", i+1, buildStep.Run)
		stepCtx, cancel := context.WithTimeout(ctx, e.BuildStepTimeout)
		_, err := e.run(stepCtx, log, "cd "+guestSourceDir+" && "+buildStep.Run)
		cancel()
		if err != nil {
			return "", fmt.Errorf("build step %d (%s): %w", i+1, buildStep.Run, err)
		}
	}
	return fmt.Sprintf("%d build steps", len(e.Def.Build)), nil
}
