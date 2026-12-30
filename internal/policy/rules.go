package policy

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"
)

// Rule makes a tool's default stricter when an argument has a certain value.
type Rule struct {
	Tool     string         `json:"tool"`
	Argument string         `json:"argument"`
	Op       string         `json:"op"`
	Value    jsontext.Value `json:"value"`
	Action   Decision       `json:"action"`

	// matches reports whether an argument value triggers the rule. That
	// includes every value it cannot judge.
	matches func(jsontext.Value) bool
}

// DecideCall returns the decision for one call and the rules behind it. The
// rules are empty if the tool's default already gives that decision.
func (p *Policy) DecideCall(tool string, args jsontext.Value) (Decision, []Rule) {
	decision := p.Decide(tool)
	if decision == Deny {
		return Deny, nil
	}
	var matched []Rule
	for _, rule := range p.Rules {
		if rule.Tool != tool || rule.Action == Allow || !rule.matchesArgs(args) {
			continue
		}
		switch {
		case rule.Action == decision:
			matched = append(matched, rule)
		case rule.Action == Deny || decision == Allow:
			decision, matched = rule.Action, []Rule{rule}
		}
	}
	return decision, matched
}

// Ignored returns the rules that have no effect because they would relax a
// tool's default.
func (p *Policy) Ignored() []Rule {
	var ignored []Rule
	for _, rule := range p.Rules {
		if rule.Action == Allow {
			ignored = append(ignored, rule)
		}
	}
	return ignored
}

func (r Rule) matchesArgs(args jsontext.Value) bool {
	var fields map[string]jsontext.Value
	if json.Unmarshal(args, &fields) != nil {
		return true
	}
	for name := range fields {
		// Some servers ignore case and could use this value instead of the one
		// we would check.
		if name != r.Argument && strings.EqualFold(name, r.Argument) {
			return true
		}
	}
	value, ok := fields[r.Argument]
	return !ok || r.matches(value)
}

// prepare checks a rule from a file and gets it ready for use.
func (r *Rule) prepare(p *Policy) error {
	switch {
	case r.Tool == "":
		return errors.New(`"tool" is missing`)
	case !slices.Contains(p.Allow, r.Tool) && !slices.Contains(p.Ask, r.Tool):
		return fmt.Errorf(`the tool %q is in neither "allow" nor "ask"`, r.Tool)
	case r.Argument == "":
		return errors.New(`"argument" is missing`)
	case r.Action != Allow && r.Action != Ask && r.Action != Deny:
		return fmt.Errorf(`"action" must be "ask" or "deny", not %q`, r.Action)
	case r.Value == nil:
		return errors.New(`"value" is missing`)
	}

	switch r.Op {
	case ">", ">=", "<", "<=":
		limit, ok := number(r.Value)
		if !ok {
			return fmt.Errorf(`"value" must be a number of a usual size for %q`, r.Op)
		}
		r.matches = func(v jsontext.Value) bool {
			n, ok := number(v)
			return !ok || compare(n.Cmp(limit), r.Op)
		}
	case "contains", "equals":
		want, ok := text(r.Value)
		if !ok {
			return fmt.Errorf(`"value" must be text for %q`, r.Op)
		}
		if r.Op == "contains" && want == "" {
			return errors.New(`"value" is empty, and all text contains that`)
		}
		equals := r.Op == "equals"
		r.matches = func(v jsontext.Value) bool {
			got, ok := text(v)
			return !ok || equals && got == want || !equals && strings.Contains(got, want)
		}
	case "outside":
		dir, ok := text(r.Value)
		if !ok || !strings.HasPrefix(dir, "/") {
			return errors.New(`"value" must be a directory starting with "/" for "outside"`)
		}
		r.matches = func(v jsontext.Value) bool {
			path, ok := text(v)
			return !ok || !inside(path, dir)
		}
	default:
		return fmt.Errorf("unknown op %q", r.Op)
	}
	return nil
}

func compare(sign int, op string) bool {
	switch op {
	case ">":
		return sign > 0
	case ">=":
		return sign >= 0
	case "<":
		return sign < 0
	default:
		return sign <= 0
	}
}

// number reads a JSON number exactly, because rounding could move a value to
// the other side of a limit. Extreme ones are refused: working them out exactly
// could use up all memory.
func number(v jsontext.Value) (*big.Rat, bool) {
	const maxDigits, maxExponent = 1000, 1000
	if v.Kind() != '0' || len(v) > maxDigits {
		return nil, false
	}
	if i := strings.IndexAny(string(v), "eE"); i >= 0 {
		exponent, err := strconv.Atoi(string(v[i+1:]))
		if err != nil || exponent > maxExponent || exponent < -maxExponent {
			return nil, false
		}
	}
	return new(big.Rat).SetString(string(v))
}

func text(v jsontext.Value) (string, bool) {
	var s string
	if v.Kind() != '"' || json.Unmarshal(v, &s) != nil {
		return "", false
	}
	return s, true
}
