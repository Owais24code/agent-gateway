// Package policy decides which tools may be called.
package policy

import (
	"encoding/json/v2"
	"fmt"
	"os"
	"slices"
)

// Policy lists the allowed tools. Everything else is denied, so a tool that a
// server adds later stays blocked until someone chooses to allow it.
type Policy struct {
	Allow []string `json:"allow"`
}

// Load reads a policy file. It rejects anything unclear, such as a misspelled
// or repeated key, because guessing could allow more than was meant.
func Load(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Policy
	if err := json.Unmarshal(data, &p, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("policy %s: %w", path, err)
	}
	if p.Allow == nil {
		return nil, fmt.Errorf(`policy %s: "allow" is missing`, path)
	}
	if slices.Contains(p.Allow, "") {
		return nil, fmt.Errorf("policy %s: a tool name is empty", path)
	}
	return &p, nil
}

func (p *Policy) Allows(tool string) bool {
	return tool != "" && slices.Contains(p.Allow, tool)
}
