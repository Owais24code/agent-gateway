package policy

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// inside reports whether path is surely below dir. The path does not have to
// exist. The directory itself does not count, since deleting or moving it is
// not a change inside it.
func inside(path, dir string) bool {
	// Only the server knows what a relative path, "~" or a URL refers to.
	if !strings.HasPrefix(path, "/") {
		return false
	}
	root, err := resolve(filepath.Clean(dir))
	if err != nil {
		return false
	}
	// The system follows a symlink before applying the ".." after it. Some
	// programs drop both parts first and end up elsewhere.
	for _, reading := range []string{path, filepath.Clean(path)} {
		resolved, err := resolve(reading)
		if err != nil || !strings.HasPrefix(resolved, strings.TrimSuffix(root, "/")+"/") || resolved == root {
			return false
		}
	}
	return true
}

// resolve follows every symlink in an absolute path. Unlike
// filepath.EvalSymlinks, it accepts parts that do not exist, because a call may
// be about to create them.
func resolve(path string) (string, error) {
	const maxLinks = 100
	links := 0
	resolved := "/"
	rest := strings.Split(path, "/")
	for len(rest) > 0 {
		part := rest[0]
		rest = rest[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			resolved = filepath.Dir(resolved)
			continue
		}
		next := filepath.Join(resolved, part)
		info, err := os.Lstat(next)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		if err != nil || info.Mode()&fs.ModeSymlink == 0 {
			resolved = next
			continue
		}
		if links++; links > maxLinks {
			return "", errors.New("too many symlinks")
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", err
		}
		if strings.HasPrefix(target, "/") {
			resolved = "/"
		}
		rest = append(strings.Split(target, "/"), rest...)
	}
	return resolved, nil
}
