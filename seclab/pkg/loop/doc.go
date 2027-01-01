// Package loop drives white-box recon and the
// worker/verifier/director/operator iteration over a lab that bring-up
// already took to green. Each iteration runs autonomous worker turns,
// verification, direction, and an operator drain, with every role's
// tool surface gated to its phase. The labdef author has its own REPL in
// pkg/author; bring-up failures never enter this loop.
//
// No seclab package imports secagent/orchestrator.
package loop
