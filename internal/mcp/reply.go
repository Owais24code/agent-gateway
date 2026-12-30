package mcp

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// IDKey returns a key that is equal for equal ids, however they are written.
// Strings and numbers never share a key. It reports false for anything that is
// not a valid id.
func IDKey(id jsontext.Value) (string, bool) {
	switch id.Kind() {
	case '"':
		s, ok := text(id)
		return "string " + s, ok
	case '0':
		n := string(id)
		if strings.ContainsAny(n, ".eE") {
			// Some languages write 1 as 1.0. Plain integers skip this, because
			// large ones would lose digits.
			f, err := strconv.ParseFloat(n, 64)
			if err != nil {
				return "", false
			}
			n = strconv.FormatFloat(f, 'f', -1, 64)
		}
		if n == "-0" {
			n = "0"
		}
		return "number " + n, true
	default:
		return "", false
	}
}

// looseID finds ids in text that is not valid JSON.
var looseID = regexp.MustCompile(`"(?i:id)"\s*:\s*("(?:[^"\\]|\\.)*"|-?[0-9][0-9.eE+-]*)`)

// ReplyIDs returns every id that some client could take a server line to be
// answering. It is lenient on purpose: a line too unclear to filter still has
// to be recognized, so that it can be held back.
func ReplyIDs(line []byte) []jsontext.Value {
	line = trimEnding(line)
	if !bytes.ContainsRune(line, '\r') {
		dec := jsontext.NewDecoder(bytes.NewReader(line),
			jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
		ids, err := replyIDs(dec)
		if err == nil {
			if _, err = dec.ReadToken(); err == io.EOF {
				return ids
			}
		}
	}
	var ids []jsontext.Value
	for _, match := range looseID.FindAllSubmatch(line, -1) {
		ids = append(ids, match[1])
	}
	return ids
}

func replyIDs(dec *jsontext.Decoder) ([]jsontext.Value, error) {
	var ids []jsontext.Value
	switch dec.PeekKind() {
	case '[': // a batch
		if _, err := dec.ReadToken(); err != nil {
			return nil, err
		}
		for dec.PeekKind() != ']' {
			more, err := replyIDs(dec)
			if err != nil {
				return nil, err
			}
			ids = append(ids, more...)
		}
		_, err := dec.ReadToken()
		return ids, err
	case '{':
	default:
		_, err := dec.ReadValue()
		return nil, err
	}

	if _, err := dec.ReadToken(); err != nil {
		return nil, err
	}
	var hasMethod, hasOutcome bool
	for dec.PeekKind() != '}' {
		token, err := dec.ReadToken()
		if err != nil {
			return nil, err
		}
		name := token.String()
		value, err := dec.ReadValue()
		if err != nil {
			return nil, err
		}
		switch {
		case strings.EqualFold(name, "id"):
			ids = append(ids, value.Clone())
		case name == "method":
			hasMethod = true
		case strings.EqualFold(name, "result"), strings.EqualFold(name, "error"):
			hasOutcome = true
		}
	}
	if hasMethod && !hasOutcome {
		// The server's own request. Its ids are unrelated to the client's.
		ids = nil
	}
	_, err := dec.ReadToken()
	return ids, err
}

// FilterTools removes the tools that keep rejects from a tools/list reply. All
// other bytes stay as the server wrote them, so nothing we do not know about
// is lost. It fails if the reply could be read in more than one way.
func FilterTools(line []byte, keep func(tool string) bool) ([]byte, error) {
	message := trimEnding(line)
	if bytes.ContainsRune(message, '\r') {
		return nil, errAmbiguous
	}
	fields, err := members(message)
	if err != nil {
		return nil, err
	}
	if hasOtherCase(fields, "id", "method", "result", "error") {
		return nil, errAmbiguous
	}
	_, hasMethod := fields["method"]
	_, hasError := fields["error"]
	result, hasResult := fields["result"]
	if hasMethod || hasError == hasResult {
		return nil, errAmbiguous
	}
	if hasError {
		return line, nil
	}

	inResult, err := members(result.of(message))
	if err != nil {
		return nil, err
	}
	tools, ok := inResult["tools"]
	if !ok || hasOtherCase(inResult, "tools") {
		return nil, errAmbiguous
	}
	tools = tools.shift(result.start)
	entries, err := elements(tools.of(message))
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return line, nil
	}

	first := entries[0].shift(tools.start)
	last := entries[len(entries)-1].shift(tools.start)
	var kept [][]byte
	for _, entry := range entries {
		raw := entry.shift(tools.start).of(message)
		if name, ok := toolName(raw); ok && keep(name) {
			kept = append(kept, raw)
		}
	}
	if len(kept) == len(entries) {
		return line, nil
	}
	return bytes.Join([][]byte{line[:first.start], bytes.Join(kept, []byte(",")), line[last.end:]}, nil), nil
}

func toolName(entry []byte) (string, bool) {
	var fields map[string]jsontext.Value
	if json.Unmarshal(entry, &fields) != nil || hasOtherCase(fields, "name") {
		return "", false
	}
	return text(fields["name"])
}

func trimEnding(line []byte) []byte {
	line = bytes.TrimSuffix(line, []byte("\n"))
	return bytes.TrimSuffix(line, []byte("\r"))
}

// span is where a value sits in the text around it.
type span struct{ start, end int }

func (s span) of(data []byte) []byte { return data[s.start:s.end] }
func (s span) shift(by int) span     { return span{s.start + by, s.end + by} }

// members finds the values in an object. Like json/v2, the decoder rejects
// duplicate keys and invalid text at any depth.
func members(data []byte) (map[string]span, error) {
	found := map[string]span{}
	err := walk(data, '{', '}', func(name string, value span) { found[name] = value })
	return found, err
}

func elements(data []byte) ([]span, error) {
	var found []span
	err := walk(data, '[', ']', func(_ string, value span) { found = append(found, value) })
	return found, err
}

func walk(data []byte, open, end jsontext.Kind, visit func(name string, value span)) error {
	dec := jsontext.NewDecoder(bytes.NewReader(data))
	if dec.PeekKind() != open {
		return errAmbiguous
	}
	if _, err := dec.ReadToken(); err != nil {
		return err
	}
	for dec.PeekKind() != end {
		var name string
		if open == '{' {
			token, err := dec.ReadToken()
			if err != nil {
				return err
			}
			name = token.String()
		}
		value, err := dec.ReadValue()
		if err != nil {
			return err
		}
		stop := int(dec.InputOffset())
		visit(name, span{stop - len(value), stop})
	}
	if _, err := dec.ReadToken(); err != nil {
		return err
	}
	if _, err := dec.ReadToken(); err != io.EOF {
		return errAmbiguous
	}
	return nil
}
