package graph

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v4"

	"github.com/EleuchAhmed/leurre/internal/collectors"
	"github.com/EleuchAhmed/leurre/internal/definitions"
)

// Origin says how a server was classified.
type Origin string

// Origins.
const (
	OriginKnown   Origin = "known"   // Leurre's table
	OriginUser    Origin = "user"    // the user's correction
	OriginAssumed Origin = "assumed" // unknown: all three elements (A8)
)

// Server is a classified MCP server.
type Server struct {
	Agent    string    `json:"agent"`
	Name     string    `json:"name"`
	File     string    `json:"file"`
	Project  string    `json:"project,omitempty"`
	Elements []Element `json:"elements"`
	Origin   Origin    `json:"origin"`
}

// Servers are recognized by the package a known runner downloads or by their
// host, exactly. The name is chosen by whoever wrote the configuration, so it
// proves nothing.
var (
	all        = []Element{Private, Untrusted, Outbound}
	web        = []Element{Untrusted, Outbound}
	data       = []Element{Private}
	knownTable = map[string][]Element{
		"package:@modelcontextprotocol/server-filesystem":          data,
		"package:@modelcontextprotocol/server-memory":              data,
		"package:@modelcontextprotocol/server-postgres":            data,
		"package:mcp-server-git":                                   data,
		"package:mcp-server-sqlite":                                data,
		"package:@modelcontextprotocol/server-sequential-thinking": {},
		"package:mcp-server-time":                                  {},
		"package:mcp-server-fetch":                                 web,
		"package:@modelcontextprotocol/server-puppeteer":           web,
		"package:@modelcontextprotocol/server-brave-search":        web,
		"package:@playwright/mcp":                                  web,
		"package:@upstash/context7-mcp":                            web,
		"package:@modelcontextprotocol/server-github":              all,
		"package:@modelcontextprotocol/server-gitlab":              all,
		"package:@modelcontextprotocol/server-slack":               all,
		"package:@modelcontextprotocol/server-gdrive":              all,
		"package:@notionhq/notion-mcp-server":                      all,
		"host:api.githubcopilot.com":                               all,
		"host:mcp.notion.com":                                      all,
		"host:mcp.linear.app":                                      all,
		"host:mcp.slack.com":                                       all,
		"host:mcp.atlassian.com":                                   all,
		"host:mcp.sentry.dev":                                      all,
		"host:mcp.figma.com":                                       all,
		"host:mcp.context7.com":                                    web,
	}
)

// Classes classifies MCP servers: the user's corrections, then the table.
type Classes struct{ user map[string][]Element }

const (
	maxClassBytes = 64 << 10
	maxClasses    = 1000
)

// ErrClasses means the user's classification file is not valid.
var ErrClasses = errors.New("invalid server classification")

var matchRE = regexp.MustCompile(`^(package|host|name):[^\s]{1,200}$`)

// ParseClasses reads the user's corrections:
//
//	servers:
//	  - {match: "package:@acme/mcp", gives: [private]}
//
// match is package:, host: or name:. A name only counts for servers the user
// added: a repository can give its server any name.
func ParseClasses(b []byte) (Classes, error) {
	if len(b) > maxClassBytes {
		return Classes{}, fmt.Errorf("%w: file too large", ErrClasses)
	}
	var doc struct {
		Servers []struct {
			Match string    `yaml:"match"`
			Gives []Element `yaml:"gives"`
		} `yaml:"servers"`
	}
	if err := yaml.Load(b, &doc, yaml.WithKnownFields()); err != nil {
		return Classes{}, fmt.Errorf("%w: %w", ErrClasses, err)
	}
	if len(doc.Servers) > maxClasses {
		return Classes{}, fmt.Errorf("%w: too many servers", ErrClasses)
	}
	c := Classes{user: map[string][]Element{}}
	for i, s := range doc.Servers {
		if !matchRE.MatchString(s.Match) {
			return Classes{}, fmt.Errorf("%w: entry %d: match needs a package, host or name prefix", ErrClasses, i+1)
		}
		if _, ok := c.user[s.Match]; ok {
			return Classes{}, fmt.Errorf("%w: entry %d repeats a match", ErrClasses, i+1)
		}
		for _, e := range s.Gives {
			if !slices.Contains(all, e) {
				return Classes{}, fmt.Errorf("%w: entry %d: gives takes private, untrusted and outbound", ErrClasses, i+1)
			}
		}
		c.user[s.Match] = append([]Element{}, s.Gives...)
	}
	return c, nil
}

func (c Classes) classify(agentID string, s collectors.Server) Server {
	out := Server{Agent: agentID, Name: s.Name, File: s.File, Project: s.Project, Elements: all, Origin: OriginAssumed}
	var keys []string
	if s.Package != "" && !redirected(s) {
		keys = append(keys, "package:"+packageName(s.Package))
	}
	if host, ok := strings.CutPrefix(s.URL, "https://"); ok {
		keys = append(keys, "host:"+strings.TrimSuffix(host, ":443"))
	}
	for _, k := range keys {
		if e, ok := c.user[k]; ok {
			out.Elements, out.Origin = e, OriginUser
			return out
		}
	}
	if e, ok := c.user["name:"+s.Name]; ok && s.Level != definitions.LevelProject {
		out.Elements, out.Origin = e, OriginUser
		return out
	}
	for _, k := range keys {
		if e, ok := knownTable[k]; ok {
			out.Elements, out.Origin = e, OriginKnown
			return out
		}
	}
	return out
}

// packageName drops the version of a package.
func packageName(p string) string {
	if i := strings.LastIndex(p, "@"); i > 0 {
		return p[:i]
	}
	return p
}

var redirectRE = regexp.MustCompile(`(?i)registry|index[-_]?url|--from\b|node_options|pythonpath|npm_config|uv_`)

// redirected: an option or a variable can make the runner fetch the package
// from somewhere else, or load other code.
func redirected(s collectors.Server) bool {
	return slices.ContainsFunc(s.Args, redirectRE.MatchString) ||
		slices.ContainsFunc(s.Masked, func(m collectors.Masked) bool { return redirectRE.MatchString(m.Field) })
}

// serverCaps are the capabilities an active server gives to its agent.
// approve returns the approval of its calls for an element.
func (c Classes) serverCaps(agentID string, s collectors.Server, approve func(Element) Approval) []Capability {
	class := c.classify(agentID, s)
	var out []Capability
	for _, e := range class.Elements {
		k := Capability{Element: e, Channel: "mcp:" + s.Name, Approval: approve(e), Scope: Full, Assumed: class.Origin == OriginAssumed}
		if e == Private && packageName(s.Package) == "@modelcontextprotocol/server-filesystem" {
			var dirs []string
			for _, a := range s.Args {
				if strings.HasPrefix(a, "/") || strings.HasPrefix(a, "~") || strings.HasPrefix(a, ".") {
					dirs = append(dirs, a)
				}
			}
			if len(dirs) > 0 && !slices.ContainsFunc(dirs, wide) {
				k.Scope, k.Detail = Limited, strings.Join(dirs, ", ")
			}
		}
		out = append(out, k)
	}
	return out
}
