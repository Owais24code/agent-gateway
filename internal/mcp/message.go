// Package mcp reads the few message fields the gateway needs.
package mcp

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"strings"
)

// Call is a request to run a tool.
type Call struct {
	ID   jsontext.Value // empty for a notification
	Tool string         // empty if the message has no usable name
	Args jsontext.Value // empty if there are none
}

// Line is what one line from the client contains.
type Line struct {
	Calls []Call
	// Lists holds the ids of tools/list requests.
	Lists []jsontext.Value
	// Batch means the line holds an array of messages, which older MCP
	// revisions allow.
	Batch bool
	// Cancels is the id of a request the client no longer waits for, as raw
	// JSON, or empty.
	Cancels string
}

var errAmbiguous = errors.New("message can be read in more than one way")

// Read finds the tool calls in a line. It fails on anything another parser
// could read differently, because a call hidden that way would go unseen.
func Read(line []byte) (Line, error) {
	line = trimEnding(line)
	// Python servers also end a line at a carriage return, so they could see
	// several messages where we see one. JSON never needs a raw one.
	if bytes.ContainsRune(line, '\r') {
		return Line{}, errAmbiguous
	}
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return Line{}, nil
	}

	messages := []jsontext.Value{line}
	batch := line[0] == '['
	if batch {
		if err := json.Unmarshal(line, &messages); err != nil {
			return Line{}, err
		}
	}
	result := Line{Batch: batch}
	for _, message := range messages {
		if err := result.add(message); err != nil {
			return Line{}, err
		}
	}
	return result, nil
}

func (l *Line) add(message jsontext.Value) error {
	// json/v2 rejects duplicate keys and invalid text.
	var fields map[string]jsontext.Value
	if err := json.Unmarshal(message, &fields); err != nil {
		return err
	}
	if fields == nil || hasOtherCase(fields, "method", "params", "id") {
		return errAmbiguous
	}
	if _, ok := fields["method"]; !ok {
		return nil // a response
	}
	method, ok := text(fields["method"])
	if !ok {
		return errAmbiguous
	}
	var params map[string]jsontext.Value
	if json.Unmarshal(fields["params"], &params) != nil {
		params = nil
	}

	switch method {
	case "tools/call":
		if hasOtherCase(params, "name", "arguments") {
			return errAmbiguous
		}
		tool, _ := text(params["name"])
		l.Calls = append(l.Calls, Call{ID: fields["id"], Tool: tool, Args: params["arguments"]})
	case "tools/list":
		if id, ok := fields["id"]; ok {
			l.Lists = append(l.Lists, id)
		}
	case "notifications/cancelled":
		l.Cancels = string(params["requestId"])
	}
	return nil
}

// hasOtherCase reports keys like "Name" next to or instead of "name". Some
// servers treat them as the same field and others do not.
func hasOtherCase[V any](fields map[string]V, names ...string) bool {
	for key := range fields {
		for _, name := range names {
			if key != name && strings.EqualFold(key, name) {
				return true
			}
		}
	}
	return false
}

func text(value jsontext.Value) (string, bool) {
	var s string
	if value.Kind() != '"' || json.Unmarshal(value, &s) != nil {
		return "", false
	}
	return s, true
}
