// Package mcpserver is the IDS's MCP server
// (docs/mcp/development-plan-mcp.md): it offers an AI assistant tools that
// read the IDS's state and propose changes, and answers each through the
// dashboard's API with an access token (MC1, MC2). It touches no file of
// the IDS: the dashboard stays the only writer, and a person applies every
// change there (MC3).
package mcpserver

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// TokenPrefix starts every access token of the dashboard, so that secret
// scanners can find a token that leaked (choice 1).
const TokenPrefix = "ids_"

// The part after the prefix is crypto/rand.Text: base32 letters and
// digits, 26 of them today; a later Go may make it longer.
const (
	minTokenChars = 26
	maxTokenChars = 64
)

// maxTokenFile is the most a token file may hold: a token, white space and
// a line break.
const maxTokenFile = 1 << 10

var errNotToken = errors.New("this is not an access token of the dashboard: a token starts with " + TokenPrefix +
	" followed by at least 26 capital letters and digits; make one on the dashboard's Account page")

// CheckToken reports whether t has the form of an access token. It never
// quotes t, which could be a password given by mistake.
func CheckToken(t string) error {
	rest, ok := strings.CutPrefix(t, TokenPrefix)
	if !ok || len(rest) < minTokenChars || len(rest) > maxTokenChars {
		return errNotToken
	}
	for _, c := range rest {
		if !(c >= 'A' && c <= 'Z' || c >= '2' && c <= '7') {
			return errNotToken
		}
	}
	return nil
}

// ReadToken reads the access token in the file at path. The file must be a
// regular file that only its owner can read, as ssh asks of a key: a
// token others can read is a token others can use.
func ReadToken(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("the token file: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("the token file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("the token file %s is not a regular file", path)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return "", fmt.Errorf("the token file %s can be read by others (mode %04o): make it yours only, with chmod 600", path, perm)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxTokenFile+1))
	if err != nil {
		return "", fmt.Errorf("the token file: %w", err)
	}
	if len(b) > maxTokenFile {
		return "", fmt.Errorf("the token file %s holds more than a token", path)
	}
	t := strings.TrimSpace(string(b))
	if err := CheckToken(t); err != nil {
		return "", fmt.Errorf("the token file %s: %w", path, err)
	}
	return t, nil
}
