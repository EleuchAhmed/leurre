package report

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/EleuchAhmed/leurre/internal/graph"
)

// The subset of SARIF 2.1.0 that is written.
type (
	sarifLog struct {
		Schema  string     `json:"$schema"`
		Version string     `json:"version"`
		Runs    []sarifRun `json:"runs"`
	}
	sarifRun struct {
		Tool        sarifTool         `json:"tool"`
		Invocations []sarifInvocation `json:"invocations"`
		Results     []sarifResult     `json:"results"`
	}
	sarifTool struct {
		Driver sarifDriver `json:"driver"`
	}
	sarifDriver struct {
		Name    string      `json:"name"`
		Version string      `json:"version"`
		URI     string      `json:"informationUri"`
		Rules   []sarifRule `json:"rules"`
	}
	sarifRule struct {
		ID     string       `json:"id"`
		Name   string       `json:"name"`
		Short  sarifMessage `json:"shortDescription"`
		Full   sarifMessage `json:"fullDescription"`
		Config sarifConfig  `json:"defaultConfiguration"`
	}
	sarifConfig struct {
		Level string `json:"level"`
	}
	sarifMessage struct {
		Text string `json:"text"`
	}
	sarifInvocation struct {
		Successful    bool                `json:"executionSuccessful"`
		Notifications []sarifNotification `json:"toolExecutionNotifications"`
	}
	sarifNotification struct {
		Level   string       `json:"level"`
		Message sarifMessage `json:"message"`
	}
	sarifResult struct {
		Rule         string            `json:"ruleId"`
		Index        int               `json:"ruleIndex"`
		Level        string            `json:"level"`
		Message      sarifMessage      `json:"message"`
		Locations    []sarifLocation   `json:"locations"`
		Fingerprints map[string]string `json:"partialFingerprints"`
	}
	sarifLocation struct {
		Physical sarifPhysical `json:"physicalLocation"`
	}
	sarifPhysical struct {
		Artifact sarifArtifact `json:"artifactLocation"`
		Region   sarifRegion   `json:"region"`
	}
	sarifArtifact struct {
		URI string `json:"uri"`
	}
	sarifRegion struct {
		StartLine int `json:"startLine"`
	}
)

func rule(id, name, level, short, full string) sarifRule {
	return sarifRule{ID: id, Name: name, Short: sarifMessage{short}, Full: sarifMessage{full}, Config: sarifConfig{level}}
}

// sarifRules: an ID is never reused for something else.
var sarifRules = []sarifRule{
	rule("LEURRE001", "HooksDisabled", "error", "Agent hooks switched off by the repository",
		"This setting switches off every hook, including security hooks, for whoever opens an AI agent in this repository."),
	rule("LEURRE002", "UnknownMcpServer", "warning", "MCP server Leurre does not know",
		"The repository declares an MCP server whose effects are not known. It is assumed to read untrusted content, read private data and send data out."),
	rule("LEURRE003", "LiteralValue", "warning", "Value that may be a secret in a configuration file",
		"A value is written in the file where an environment variable could be used. Leurre hides it and does not know whether it is a secret."),
	rule("LEURRE004", "RepositoryHook", "warning", "Hook that runs a program",
		"The repository declares a hook: once the project is trusted, the agent runs it on the machine of whoever opens it."),
	rule("LEURRE005", "BroadPermission", "warning", "Permission granted without a question",
		"Once the project is trusted, this rule lets the agent use the tool without asking."),
	rule("LEURRE006", "FileNotRead", "warning", "Configuration that could not be read",
		"Leurre skipped this file or field. What it holds is not in the results."),
}

// SARIF writes what a repository's own configuration files bring, for code
// scanning. Leak paths are not included: they depend on the machine of
// whoever opens the repository. s must come from a scan of the repository,
// where "~" is its root.
func SARIF(w io.Writer, s Scan) error {
	d, err := NewDocument(s)
	if err != nil {
		return err
	}
	var results []sarifResult
	add := func(id, file, text string) {
		i := slices.IndexFunc(sarifRules, func(r sarifRule) bool { return r.ID == id })
		uri := repoURI(file)
		text = sarifText(text)
		sum := sha256.Sum256([]byte(id + "\x00" + uri + "\x00" + text))
		r := sarifResult{
			Rule: id, Index: i, Level: sarifRules[i].Config.Level, Message: sarifMessage{text},
			Locations:    []sarifLocation{{sarifPhysical{sarifArtifact{uri}, sarifRegion{1}}}},
			Fingerprints: map[string]string{"leurre/v1": hex.EncodeToString(sum[:16])},
		}
		if !slices.ContainsFunc(results, func(x sarifResult) bool { return x.Fingerprints["leurre/v1"] == r.Fingerprints["leurre/v1"] }) {
			results = append(results, r)
		}
	}
	for _, n := range d.Notices {
		add("LEURRE001", n.File, "This file "+n.Text+".")
	}
	for _, v := range d.Servers {
		if v.Origin == graph.OriginAssumed {
			add("LEURRE002", v.File, "MCP server "+v.Name+" is not known to Leurre: check what it can read and send.")
		}
	}
	for _, m := range d.Masked {
		add("LEURRE003", m.File, "Value written in the file, possibly a secret: "+m.Field)
	}
	for _, inv := range s.Inventories {
		for _, h := range inv.Hooks {
			add("LEURRE004", h.File, "Hook on "+h.Event+" runs "+orUnknown(h.Target)+".")
		}
		for _, r := range inv.Rules {
			if r.Effect == "allow" && r.Whole {
				add("LEURRE005", r.File, "Every use of "+r.Tool+" is allowed without a question.")
			}
		}
	}
	for _, x := range d.Skipped {
		add("LEURRE006", x.File, "Skipped: "+strings.TrimSpace(x.Field+" "+x.Reason)+".")
	}
	slices.SortStableFunc(results, func(a, b sarifResult) int {
		if c := strings.Compare(a.Locations[0].Physical.Artifact.URI, b.Locations[0].Physical.Artifact.URI); c != 0 {
			return c
		}
		return a.Index - b.Index
	})

	notes := []sarifNotification{note("Only the repository's own files were read. Leak paths depend on each user's machine and are not computed here: run leurre scan there.")}
	for _, x := range d.BlindSpots[len(general):] {
		text := x.Text
		if x.Agent != "" {
			text = d.name(x.Agent) + ": " + text
		}
		notes = append(notes, note(text))
	}
	return encode(w, sarifLog{
		Schema: "https://json.schemastore.org/sarif-2.1.0.json", Version: "2.1.0",
		Runs: []sarifRun{{
			Tool:        sarifTool{sarifDriver{"Leurre", s.Version, "https://github.com/EleuchAhmed/leurre", sarifRules}},
			Invocations: []sarifInvocation{{true, notes}},
			Results:     orEmpty(results),
		}},
	})
}

func note(text string) sarifNotification {
	return sarifNotification{"note", sarifMessage{sarifText(text)}}
}

func orUnknown(target string) string {
	if target == "" || target == "***" {
		return "a program that is not shown"
	}
	return target
}

// sarifText: viewers turn [text](address) into a link.
func sarifText(s string) string {
	return strings.NewReplacer(`\`, `\\`, "[", `\[`, "]", `\]`).Replace(plain(s))
}

// repoURI is the path of a file relative to the repository.
func repoURI(file string) string {
	file = strings.TrimPrefix(path.Clean(strings.TrimPrefix(file, "~")), "/")
	if file == "" || file == "." {
		return "."
	}
	return (&url.URL{Path: file}).EscapedPath()
}
