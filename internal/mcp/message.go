// Package mcp reads the few message fields the gateway needs.
package mcp

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
)

// Call is a request to run a tool.
type Call struct {
	ID   jsontext.Value // empty for a notification
	Tool string         // empty if the message has no usable name
}

// Line is what one line from the client contains.
type Line struct {
	Calls []Call
	// Batch means the line holds an array of messages, which older MCP
	// revisions allow.
	Batch bool
}

var errAmbiguous = errors.New("message can be read in more than one way")

// Read finds the tool calls in a line. It fails on anything another parser
// could read differently, because a call hidden that way would go unseen.
func Read(line []byte) (Line, error) {
	line = bytes.TrimSuffix(line, []byte("\n"))
	line = bytes.TrimSuffix(line, []byte("\r"))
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
		call, err := readMessage(message)
		if err != nil {
			return Line{}, err
		}
		if call != nil {
			result.Calls = append(result.Calls, *call)
		}
	}
	return result, nil
}

func readMessage(message jsontext.Value) (*Call, error) {
	// json/v2 rejects duplicate keys and invalid text. The map keeps keys that
	// differ only in case apart.
	var fields map[string]jsontext.Value
	if err := json.Unmarshal(message, &fields); err != nil {
		return nil, err
	}
	if fields == nil {
		return nil, errAmbiguous
	}
	method, ok := fields["method"]
	if !ok {
		return nil, nil // a response
	}
	name, ok := text(method)
	if !ok {
		return nil, errAmbiguous
	}
	if name != "tools/call" {
		return nil, nil
	}
	call := &Call{ID: fields["id"]}
	var params map[string]jsontext.Value
	if json.Unmarshal(fields["params"], &params) == nil {
		call.Tool, _ = text(params["name"])
	}
	return call, nil
}

func text(value jsontext.Value) (string, bool) {
	var s string
	if value.Kind() != '"' || json.Unmarshal(value, &s) != nil {
		return "", false
	}
	return s, true
}
