// Package definitions embeds the YAML definition of each AI agent in the
// binary (D10, D29). It holds data only: internal/definitions parses it.
package definitions

import "embed"

// FS holds one <agent>.yaml per agent.
//
//go:embed *.yaml
var FS embed.FS
