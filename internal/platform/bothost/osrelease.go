package bothost

import (
	"bufio"
	"bytes"
	"strings"
)

// osReleaseValue is the value of key in an os-release file, read by the
// file's rules (os-release(5)): one KEY=value assignment per line, blank
// lines and lines starting with # ignored, a value in single or double
// quotes or none, with shell escapes. The last assignment of key wins; one
// that does not parse as a shell word is no value, so it never matches.
func osReleaseValue(data []byte, key string) (string, bool) {
	value, found := "", false
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || k != key {
			continue
		}
		value, found = shellWord(v)
	}
	if sc.Err() != nil {
		return "", false
	}
	return value, found
}

// shellWord reads s as one shell word: single quotes keep everything up to
// the next single quote, double quotes take a backslash before $ ` " and \,
// and outside quotes a backslash takes the next byte. An unquoted space or
// shell operator, an unescaped $ or `, or an open quote is no word.
func shellWord(s string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(s); {
		switch c := s[i]; c {
		case '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return "", false
			}
			b.WriteString(s[i+1 : i+1+j])
			i += j + 2
		case '"':
			n, ok := doubleQuoted(&b, s[i+1:])
			if !ok {
				return "", false
			}
			i += n + 1
		case '\\':
			if i+1 >= len(s) {
				return "", false
			}
			b.WriteByte(s[i+1])
			i += 2
		case ' ', '\t', ';', '|', '&', '<', '>', '(', ')', '$', '`':
			return "", false
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String(), true
}

// doubleQuoted writes the double-quoted text at the start of s (just past
// the opening quote) to b and returns how many bytes it read, the closing
// quote included.
func doubleQuoted(b *strings.Builder, s string) (int, bool) {
	for i := 0; i < len(s); {
		switch c := s[i]; c {
		case '"':
			return i + 1, true
		case '\\':
			if i+1 < len(s) && strings.IndexByte("$`\"\\", s[i+1]) >= 0 {
				b.WriteByte(s[i+1])
				i += 2
				continue
			}
			b.WriteByte(c)
			i++
		case '$', '`':
			return 0, false
		default:
			b.WriteByte(c)
			i++
		}
	}
	return 0, false
}
