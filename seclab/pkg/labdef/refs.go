package labdef

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// CheckHostRefs verifies every host path the run depends on exists on
// the host that owns the labdef: the compose file, source.copy entries,
// health script gates, and examples. It also proves the compose file
// and script gates are covered by the copy list, since only copied
// trees reach /lab/src. hostRoot is the labdef file's directory.
// Returns the joined errors, nil when every reference resolves.
func CheckHostRefs(def *Definition, hostRoot string) error {
	var errs []error
	errf := func(path, format string, args ...any) {
		errs = append(errs, fmt.Errorf("%s: %s", path, fmt.Sprintf(format, args...)))
	}

	sourceDir := hostRoot
	switch def.Source.Kind {
	case SourceLocalDir:
		switch p := def.Source.Path; {
		case p == "" || p == ".":
		case filepath.IsAbs(filepath.FromSlash(p)):
			sourceDir = filepath.FromSlash(p)
		default:
			sourceDir = filepath.Join(hostRoot, filepath.FromSlash(p))
		}
		for _, entry := range def.Source.Copy {
			host := filepath.Join(sourceDir, filepath.FromSlash(entry))
			if _, err := os.Stat(host); err != nil {
				errf("source.copy "+entry, "%s is missing on the host", host)
			}
		}
		if def.Start.Compose != "" {
			compose := filepath.Join(sourceDir, filepath.FromSlash(def.Start.Compose))
			if info, err := os.Stat(compose); err != nil || !info.Mode().IsRegular() {
				errf("start.compose", "%s is missing on the host", compose)
			}
			if err := checkCopyCoverage(def.Start.Compose, def.Source.Copy); err != nil {
				errf("start.compose", "%v", err)
			}
		}
		for i, gate := range def.Health {
			if gate.Script == "" {
				continue
			}
			host := filepath.Join(sourceDir, filepath.FromSlash(gate.Script))
			if info, err := os.Stat(host); err != nil || !info.Mode().IsRegular() {
				errf(fmt.Sprintf("health[%d].script %s", i, gate.Script), "%s is missing on the host", host)
			}
			if err := checkCopyCoverage(gate.Script, def.Source.Copy); err != nil {
				errf(fmt.Sprintf("health[%d].script", i), "%v", err)
			}
		}
	case SourceImages:
		if def.Start.Compose != "" {
			compose := filepath.Join(hostRoot, filepath.FromSlash(def.Start.Compose))
			if info, err := os.Stat(compose); err != nil || !info.Mode().IsRegular() {
				errf("start.compose", "%s is missing on the host", compose)
			}
		}
		for i, gate := range def.Health {
			if gate.Script != "" {
				errf(fmt.Sprintf("health[%d].script", i), "%s: images source carries only compose files into the box, script gates need local-dir or git", gate.Script)
			}
		}
	case SourceGit:
		// The repo carries compose, source, and scripts.
	default:
		errf("source.kind", "%q is not a source kind", def.Source.Kind)
	}

	for i, example := range def.Examples {
		host := filepath.Join(hostRoot, filepath.FromSlash(example))
		if _, err := os.Stat(host); err != nil {
			errf(fmt.Sprintf("examples[%d] %s", i, example), "%s is missing on the host", host)
		}
	}

	return errors.Join(errs...)
}

// checkCopyCoverage proves target (a slash path relative to the source
// root) is copied into the box: it must equal or sit under one copy
// entry, where entry "." covers everything.
func checkCopyCoverage(target string, copyList []string) error {
	clean := filepath.ToSlash(filepath.Clean(target))
	for _, entry := range copyList {
		base := filepath.ToSlash(filepath.Clean(entry))
		if base == "." {
			return nil
		}
		rel, err := filepath.Rel(base, clean)
		if err != nil {
			continue
		}
		if rel == "." || (rel != ".." && !strings.HasPrefix(filepath.ToSlash(rel), "../")) {
			return nil
		}
	}
	return fmt.Errorf("%s is not covered by source.copy; add it to the copy list", target)
}
