// Package policy decides which tools may be called.
package policy

import (
	"encoding/json/v2"
	"fmt"
	"os"
	"slices"
)

// Decision is what the policy says about a tool.
type Decision string

const (
	Allow Decision = "allow"
	Ask   Decision = "ask" // a person decides on each call
	Deny  Decision = "deny"
)

// Policy lists the tools that may be called. Everything else is denied, so a
// tool that a server adds later stays blocked until someone chooses to add it.
// Rules can make a listed tool stricter for certain argument values.
type Policy struct {
	Allow []string `json:"allow"`
	Ask   []string `json:"ask"`
	Rules []Rule   `json:"rules"`
}

// Load reads a policy file. It rejects anything unclear, such as a misspelled
// or repeated key, because guessing could allow more than was meant.
func Load(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p := Policy{Ask: []string{}, Rules: []Rule{}}
	if err := json.Unmarshal(data, &p, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("policy %s: %w", path, err)
	}
	if p.Allow == nil || p.Ask == nil {
		return nil, fmt.Errorf(`policy %s: "allow" must be a list, and so must "ask" if it is there`, path)
	}
	for _, tool := range slices.Concat(p.Allow, p.Ask) {
		if tool == "" {
			return nil, fmt.Errorf("policy %s: a tool name is empty", path)
		}
		if slices.Contains(p.Allow, tool) && slices.Contains(p.Ask, tool) {
			return nil, fmt.Errorf("policy %s: %q is in both lists", path, tool)
		}
	}
	if p.Rules == nil {
		return nil, fmt.Errorf(`policy %s: "rules" must be a list`, path)
	}
	for i := range p.Rules {
		if err := p.Rules[i].prepare(&p); err != nil {
			return nil, fmt.Errorf("policy %s: rule %d: %w", path, i+1, err)
		}
	}
	return &p, nil
}

// Decide returns the rule for a tool. Names must match exactly.
func (p *Policy) Decide(tool string) Decision {
	switch {
	case slices.Contains(p.Allow, tool):
		return Allow
	case slices.Contains(p.Ask, tool):
		return Ask
	default:
		return Deny
	}
}
