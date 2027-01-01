// Package logx holds seclab's structured logger seam. It is a leaf package
// so bring-up, the operator, findings, verify, and the loop all speak one
// Logger type instead of one per package.
package logx

import (
	"fmt"
	"io"
	"maps"
	"slices"
)

// Logger receives structured diagnostics.
type Logger interface {
	Log(tag, msg string, fields map[string]any)
}

// Emit logs one entry when log is non-nil.
func Emit(log Logger, tag, msg string, fields map[string]any) {
	if log != nil {
		log.Log(tag, msg, fields)
	}
}

// WriterLogger adapts an io.Writer to Logger, one line per entry.
type WriterLogger struct{ Writer io.Writer }

// Log writes one formatted line, fields as key=value pairs in key order.
func (l WriterLogger) Log(tag, msg string, fields map[string]any) {
	_, _ = fmt.Fprintf(l.Writer, "%s %s", tag, msg)
	for _, k := range slices.Sorted(maps.Keys(fields)) {
		_, _ = fmt.Fprintf(l.Writer, " %s=%v", k, fields[k])
	}
	_, _ = fmt.Fprintln(l.Writer)
}
