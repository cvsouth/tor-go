package directory

import (
	"crypto/sha3"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// maxConsensusBytes is the maximum size of a consensus, and of a diff to one.
const maxConsensusBytes = 10 * 1024 * 1024

// diffHeader starts a consensus diff (dir-spec, "Consensus diffs"). A second line has
// the hashes of the old and the new consensus. The commands after it are those of ed.
const diffHeader = "network-status-diff-version 1\n"

// ErrBadDiff reports that a directory sent a diff that does not turn the consensus
// that the client has into another one.
var ErrBadDiff = errors.New("bad consensus diff")

// maxDiffAge returns how old the consensus may be for the client to ask for a diff.
func (c *Consensus) maxDiffAge() time.Duration {
	hours, ok := c.Params["try-diff-for-consensus-newer-than"]
	if !ok {
		hours = 72
	}
	return time.Duration(min(max(hours, 0), 8192)) * time.Hour
}

// applyConsensusDiff returns the consensus that a diff makes out of the one that has
// this signed content. The hashes in the diff only show that it fits. The result has to
// be verified like any other consensus.
func applyConsensusDiff(signed, diff string) (string, error) {
	hashes, commands, _ := strings.Cut(strings.TrimPrefix(diff, diffHeader), "\n")
	from, to, err := parseDiffHashes(hashes)
	if err != nil {
		return "", err
	}
	if sha3.Sum256([]byte(signed)) != from {
		return "", fmt.Errorf("%w: it is for another consensus", ErrBadDiff)
	}
	// The old signatures can differ from those that the directory has, so a diff deletes
	// everything from the first one to the end, whatever it is. That takes at least two
	// lines: the one that the signed content ends in, and here an empty one.
	result, err := applyEdScript(signed+"\n\n", commands)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrBadDiff, err)
	}
	if sha3.Sum256([]byte(result)) != to {
		return "", fmt.Errorf("%w: the result has the wrong hash", ErrBadDiff)
	}
	return result, nil
}

// parseDiffHashes parses the second line of a diff.
func parseDiffHashes(line string) (from, to [32]byte, err error) {
	words := strings.Split(line, " ")
	if len(words) != 3 || words[0] != "hash" || len(words[1]) != 64 || len(words[2]) != 64 {
		return from, to, fmt.Errorf("%w: no hashes", ErrBadDiff)
	}
	_, err1 := hex.Decode(from[:], []byte(words[1]))
	_, err2 := hex.Decode(to[:], []byte(words[2]))
	if err := errors.Join(err1, err2); err != nil {
		return from, to, fmt.Errorf("%w: %w", ErrBadDiff, err)
	}
	return from, to, nil
}

// applyEdScript applies the commands of a diff to a text of whole lines. They come in
// reverse order, so that each only touches lines before those of the last one. This
// makes the work linear, and the result no longer than both inputs together.
func applyEdScript(text, script string) (string, error) {
	total := strings.Count(text, "\n")
	rest := lineReader{text, total}
	var parts []string // of the result, last one first
	size := 0
	add := func(part string) {
		if part != "" {
			parts = append(parts, part)
			size += len(part)
		}
	}
	for script != "" {
		line, after, ok := strings.Cut(script, "\n")
		if !ok {
			return "", errors.New("the last line is not complete")
		}
		cmd, ok := parseEdCommand(line, rest.lines, total)
		if !ok {
			return "", fmt.Errorf("invalid command %.40q with %d of %d lines left", line, rest.lines, total)
		}
		script = after
		add(rest.cut(cmd.last))
		if cmd.action != 'a' {
			rest.cut(cmd.first - 1)
		}
		if cmd.action == 'd' {
			continue
		}
		// The new lines end with one that is only a dot. The line break before the
		// first of them belongs to the command.
		end := strings.Index(script, "\n.\n")
		if end < 0 || strings.HasPrefix(script, ".\n") {
			return "", fmt.Errorf("%.40q has no new lines, or no end", line)
		}
		add(script[:end+1])
		script = script[end+len("\n.\n"):]
	}
	add(rest.text)
	if size > maxConsensusBytes {
		return "", fmt.Errorf("the result has %d bytes", size)
	}

	var result strings.Builder
	result.Grow(size)
	for i := len(parts) - 1; i >= 0; i-- {
		result.WriteString(parts[i])
	}
	return result.String(), nil
}

// lineReader reads a text of whole lines from its end.
type lineReader struct {
	text  string // what is left
	lines int
}

// cut removes the lines after the nth one and returns them.
func (r *lineReader) cut(n int) string {
	end := len(r.text)
	for ; r.lines > n; r.lines-- {
		end = strings.LastIndexByte(r.text[:end-1], '\n') + 1
	}
	removed := r.text[end:]
	r.text = r.text[:end]
	return removed
}

// edCommand appends lines after line last ('a'), or replaces ('c') or deletes ('d')
// the lines from first to last.
type edCommand struct {
	first, last int
	action      byte
}

// parseEdCommand parses a command for a text of which only the first lines are left.
func parseEdCommand(line string, left, total int) (cmd edCommand, ok bool) {
	if line == "" {
		return cmd, false
	}
	cmd.action = line[len(line)-1]
	first, last, isRange := strings.Cut(line[:len(line)-1], ",")
	if cmd.first, ok = parseLineNumber(first); !ok {
		return cmd, false
	}
	cmd.last = cmd.first
	if isRange && last == "$" && cmd.action == 'd' {
		cmd.last = total // which is only left at the start
	} else if isRange {
		if cmd.last, ok = parseLineNumber(last); !ok {
			return cmd, false
		}
	}
	if cmd.last > left || isRange && cmd.last <= cmd.first {
		return cmd, false
	}
	if cmd.action == 'a' {
		return cmd, !isRange
	}
	return cmd, (cmd.action == 'c' || cmd.action == 'd') && cmd.first > 0
}

// parseLineNumber parses a number that has no sign.
func parseLineNumber(s string) (int, bool) {
	n, err := strconv.ParseUint(s, 10, 31)
	return int(n), err == nil
}
