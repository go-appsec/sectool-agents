// Package labdef parses and validates the seclab lab definition
// (apiVersion seclab/v1). Parsing is strict: unknown keys are
// rejected with the JSON path in the error, and cross-field rules run
// before the definition is returned.
//
// Vantages are a flat map
// with one instance each, start.compose is the only way app containers
// get created, and there is no fakes section.
package labdef
