package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		args       []string
		wantErr    error
		wantAnyErr bool
		wantOut    string
	}{
		{name: "version flag", args: []string{"--version"}, wantOut: "leurre version dev"},
		{name: "help lists subcommands", args: []string{"--help"}, wantOut: "status"},
		{name: "daemon stub", args: []string{"daemon"}, wantErr: errNotImplemented},
		{name: "hook stub", args: []string{"hook"}, wantErr: errNotImplemented},
		{name: "scan stub", args: []string{"scan"}, wantErr: errNotImplemented},
		{name: "drill stub", args: []string{"drill"}, wantErr: errNotImplemented},
		{name: "status stub", args: []string{"status"}, wantErr: errNotImplemented},
		{name: "unknown command", args: []string{"nope"}, wantAnyErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			err := run(t.Context(), tt.args, &stdout, &stderr)

			switch {
			case tt.wantErr != nil:
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("run(%v) error = %v, want %v", tt.args, err, tt.wantErr)
				}
			case tt.wantAnyErr:
				if err == nil {
					t.Fatalf("run(%v) error = nil, want an error", tt.args)
				}
			default:
				if err != nil {
					t.Fatalf("run(%v) unexpected error: %v", tt.args, err)
				}
			}
			if tt.wantOut != "" && !strings.Contains(stdout.String(), tt.wantOut) {
				t.Errorf("run(%v) stdout = %q, want it to contain %q", tt.args, stdout.String(), tt.wantOut)
			}
		})
	}
}
