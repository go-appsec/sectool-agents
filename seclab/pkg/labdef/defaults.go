package labdef

import (
	"errors"
	"fmt"
)

// OverrideNetworkMode applies a --network flag win over the labdef and
// re-derives oast.mode unless the labdef set it explicitly, then
// re-checks the pair: an explicit public OAST under an isolate override
// is a contradiction the flag cannot resolve, so it is returned. The
// rest of the definition was validated at parse and is untouched.
func OverrideNetworkMode(d *Definition, mode NetworkMode) error {
	d.Network.Mode = mode
	if !d.oastExplicit {
		if mode == NetOpen {
			d.OAST.Mode = DefaultOpenOASTMode
		} else {
			d.OAST.Mode = DefaultOASTMode
		}
	}
	var errs []error
	validateOAST(d, func(path, format string, args ...any) {
		errs = append(errs, fmt.Errorf("%s: %s", path, fmt.Sprintf(format, args...)))
	})
	return errors.Join(errs...)
}

// ApplyDefaults fills every field the schema defaults: compose project
// from the labdef name, network mode isolate, OAST mode from the
// network mode, and per-gate timeouts.
func ApplyDefaults(d *Definition) {
	if d.Start.Project == "" {
		d.Start.Project = d.Name
	}
	if d.Network.Mode == "" {
		d.Network.Mode = DefaultNetworkMode
	}
	if d.OAST.Mode == "" {
		if d.Network.Mode == NetOpen {
			d.OAST.Mode = DefaultOpenOASTMode
		} else {
			d.OAST.Mode = DefaultOASTMode
		}
	}
	for i := range d.Health {
		g := &d.Health[i]
		if g.Timeout == 0 {
			g.Timeout = DefaultGateTimeout
		}
		if g.HTTP != nil {
			if g.HTTP.Status == 0 {
				g.HTTP.Status = DefaultHTTPStatus
			}
			if g.HTTP.Timeout == 0 {
				g.HTTP.Timeout = DefaultHTTPTimeout
			}
		}
	}
}
