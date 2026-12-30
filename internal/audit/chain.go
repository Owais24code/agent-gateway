package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

// Each entry in a log file holds the hash of the entry before it and a hash of
// itself, so an entry cannot be changed, moved or removed without breaking the
// chain. The hash covers the exact bytes of the line, as if the line ended
// before the hash:
//
//	{"time":...,"prev":"<hash of the entry before>","hash":"<hash of this one>"}
const (
	hashStart = `,"hash":"`
	hashEnd   = "\"}\n"
	hashSize  = 2 * sha256.Size
)

// firstPrev stands in for the entry before the first one.
var firstPrev = strings.Repeat("0", hashSize)

func hashOf(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// chainFile appends entries to a log file that other gateways may also be
// writing to.
type chainFile struct {
	path string
	file *os.File
	size int64  // how much of the file has been checked
	head string // hash of the last entry in that part
}

// Open returns a log that continues the chain in a file, or starts a new one.
// It fails if the existing entries do not form an unbroken chain.
func Open(path string) (*Log, error) {
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	c := &chainFile{path: path, file: file, head: firstPrev}
	if err := c.locked(func() error { return nil }); err != nil {
		file.Close()
		return nil, fmt.Errorf("%w\nmove the log somewhere else to start a new one", err)
	}
	return &Log{append: c.append}, nil
}

func (c *chainFile) append(e Entry) error {
	return c.locked(func() error {
		line, err := encode(struct {
			Entry
			Prev string `json:"prev"`
		}{e, c.head})
		if err != nil {
			return err
		}
		body := bytes.TrimSuffix(line, []byte("\n"))
		hash := hashOf(body)
		full := string(body[:len(body)-1]) + hashStart + hash + hashEnd
		if _, err := c.file.WriteString(full); err != nil {
			// Half an entry would make the whole log look tampered with.
			return errors.Join(err, c.file.Truncate(c.size))
		}
		c.size += int64(len(full))
		c.head = hash
		return nil
	})
}

// locked runs f while no other gateway can write, after checking what was
// added to the file since last time.
func (c *chainFile) locked(f func() error) error {
	if err := lock(c.file, syscall.LOCK_EX); err != nil {
		return err
	}
	defer lock(c.file, syscall.LOCK_UN)
	if err := c.catchUp(); err != nil {
		return err
	}
	return f()
}

func (c *chainFile) catchUp() error {
	open, err := c.file.Stat()
	if err != nil {
		return err
	}
	// Without this, entries would keep going to a file nobody can find.
	named, err := os.Stat(c.path)
	if err != nil || !os.SameFile(open, named) {
		return fmt.Errorf("log %s was moved, replaced or deleted", c.path)
	}
	if c.size > 0 {
		end := make([]byte, hashSize+len(hashEnd))
		_, err := c.file.ReadAt(end, c.size-int64(len(end)))
		if err != nil || string(end) != c.head+hashEnd {
			return fmt.Errorf("log %s was changed while in use", c.path)
		}
	}
	added := io.NewSectionReader(c.file, c.size, open.Size()-c.size)
	head, _, err := follow(added, c.head, nil)
	if err != nil {
		return fmt.Errorf("log %s: %w", c.path, err)
	}
	c.size, c.head = open.Size(), head
	return nil
}

// follow checks that the entries in r continue the chain from head. It returns
// the new head and the number of entries, and calls seen with each hash.
func follow(r io.Reader, head string, seen func(hash string)) (string, int, error) {
	lines := bufio.NewReader(r)
	for n := 0; ; n++ {
		line, err := lines.ReadString('\n')
		if err == io.EOF && line == "" {
			return head, n, nil
		}
		if err != nil && err != io.EOF {
			return "", n, err
		}
		hash, err := checkEntry(line, head)
		if err != nil {
			return "", n, fmt.Errorf("line %d: %w", n+1, err)
		}
		if seen != nil {
			seen(hash)
		}
		head = hash
	}
}

func checkEntry(line, head string) (hash string, err error) {
	split := len(line) - len(hashStart) - hashSize - len(hashEnd)
	if split < 0 || !strings.HasPrefix(line[split:], hashStart) || !strings.HasSuffix(line, hashEnd) {
		return "", errors.New("not a complete log entry")
	}
	body := line[:split] + "}"
	hash = line[split+len(hashStart) : len(line)-len(hashEnd)]
	if hashOf([]byte(body)) != hash {
		return "", errors.New("the entry was changed")
	}
	var entry struct {
		Prev string `json:"prev"`
	}
	if err := json.Unmarshal([]byte(body), &entry); err != nil {
		return "", fmt.Errorf("not a log entry: %w", err)
	}
	if entry.Prev != head {
		return "", errors.New("the entry does not follow the one before it, so entries were removed, added or moved")
	}
	return hash, nil
}

// Summary describes a log that passed Verify.
type Summary struct {
	Entries int
	Head    string // hash of the last entry
}

// Verify checks the whole chain in a file. If head is not empty, an entry with
// that hash must be there. A head saved earlier, away from the log, reveals
// what the chain alone cannot: entries cut from the end, or a rewritten log.
func Verify(path, head string) (Summary, error) {
	file, err := os.Open(path)
	if err != nil {
		return Summary{}, err
	}
	defer file.Close()
	// Keeps a running gateway from being caught halfway through an entry.
	if err := lock(file, syscall.LOCK_SH); err != nil {
		return Summary{}, err
	}
	found := head == ""
	last, n, err := follow(file, firstPrev, func(hash string) { found = found || hash == head })
	if err != nil {
		return Summary{}, err
	}
	if !found {
		return Summary{}, errors.New("the chain is unbroken, but no entry has the given head, so entries were cut from the end or the log was rewritten")
	}
	return Summary{Entries: n, Head: last}, nil
}

func lock(file *os.File, how int) error {
	for {
		err := syscall.Flock(int(file.Fd()), how)
		if err != syscall.EINTR {
			return err
		}
	}
}
