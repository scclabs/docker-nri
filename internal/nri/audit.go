/*
Copyright 2026 scclabs.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package nri

import (
	"io"
	"log/slog"
	"os"
	"strings"
)

// NewLogger constructs a structured slog.Logger configured by level ("debug",
// "info", "warn", "error") and format ("text" or "json"). When w is nil,
// os.Stderr is used.
func NewLogger(level, format string, w io.Writer) *slog.Logger {
	if w == nil {
		w = os.Stderr
	}
	var lvl slog.Level
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}

	opts := &slog.HandlerOptions{Level: lvl}
	var handler slog.Handler
	if strings.EqualFold(strings.TrimSpace(format), "json") {
		handler = slog.NewJSONHandler(w, opts)
	} else {
		handler = slog.NewTextHandler(w, opts)
	}
	return slog.New(handler)
}

// AuditLogger emits structured security and lifecycle audit log records when Enabled.
type AuditLogger struct {
	Logger  *slog.Logger
	Enabled bool
}

// Log records a structured audit event at Info level. It is safe to call on a
// nil receiver or when auditing is disabled.
func (a *AuditLogger) Log(action, decision, reason string, attrs ...any) {
	if a == nil || !a.Enabled || a.Logger == nil {
		return
	}
	args := make([]any, 0, 8+len(attrs))
	args = append(args,
		"audit", true,
		"action", action,
		"decision", decision,
		"reason", reason,
	)
	args = append(args, attrs...)
	a.Logger.Info("audit", args...)
}
