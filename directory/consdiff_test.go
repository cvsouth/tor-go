package directory

import (
	"crypto/sha3"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// makeDiff returns a diff with these commands from a consensus with this signed content
// to another one.
func makeDiff(signed, to, commands string) string {
	return fmt.Sprintf("network-status-diff-version 1\nhash %X %x\n%s", sha3.Sum256([]byte(signed)), sha3.Sum256([]byte(to)), commands)
}

// modelEdScript is a second implementation of applyEdScript, as a check on it. It is
// slow and simple: it keeps all lines in a slice and changes that.
func modelEdScript(text, script string) (string, bool) {
	lines := strings.SplitAfter(text, "\n")
	lines = lines[:len(lines)-1] // what follows the last line break, which is nothing
	total, before := len(lines), len(lines)
	commands := strings.SplitAfter(script, "\n")
	if last := len(commands) - 1; commands[last] != "" {
		return "", false
	}
	for commands = commands[:len(commands)-1]; len(commands) > 0; {
		keep, resume, action := modelCommand(commands[0], total)
		if keep < 0 || resume > before {
			return "", false
		}
		commands = commands[1:]
		var added []string
		if action != "d" {
			end := slices.Index(commands, ".\n")
			if end <= 0 {
				return "", false
			}
			added, commands = commands[:end], commands[end+1:]
		}
		lines = slices.Concat(lines[:keep], added, lines[resume:])
		before = keep
	}
	return strings.Join(lines, ""), true
}

var modelCommands = regexp.MustCompile(`^(?:([0-9]+)(a)|([0-9]+)([cd])|([0-9]+),([0-9]+)([cd])|([0-9]+),\$(d))\n$`)

// modelCommand returns how many lines stay before those that a command removes, and
// after how many lines the text goes on. The first is negative if it is not valid.
func modelCommand(line string, total int) (keep, resume int, action string) {
	m := modelCommands.FindStringSubmatch(line)
	if m == nil {
		return -1, 0, ""
	}
	number := func(i int) int {
		n, err := strconv.Atoi(m[i])
		if err != nil {
			return 1 << 40 // too large for any text
		}
		return n
	}
	switch {
	case m[2] != "":
		return number(1), number(1), m[2]
	case m[4] != "":
		return number(3) - 1, number(3), m[4]
	case m[7] != "":
		keep, resume, action = number(5)-1, number(6), m[7]
	default:
		keep, resume, action = number(8)-1, total, m[9]
	}
	if resume <= keep+1 {
		return -1, 0, ""
	}
	return keep, resume, action
}

// numbered returns the signed content of a consensus with n lines before the signatures.
func numbered(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "line %d\n", i+1)
	}
	return b.String() + "directory-signature "
}

func TestApplyConsensusDiff(t *testing.T) {
	const signature = "directory-signature C D\nnew signature\nend\n"
	replaceSignature := "6,$d\n5a\n" + signature + ".\n"
	for _, tc := range []struct {
		name, commands string
		want           string // "" if the diff has to be refused
	}{
		{"new signature", replaceSignature, "line 1\nline 2\nline 3\nline 4\nline 5\n" + signature},
		{"all commands", replaceSignature + "4,5d\n3c\nthree\nand a half\n.\n1a\none and a half\n.\n0a\nzero\n.\n",
			"zero\nline 1\none and a half\nline 2\nthree\nand a half\n" + signature},
		{"one line deleted", replaceSignature + "1d\n", "line 2\nline 3\nline 4\nline 5\n" + signature},
		{"lines replaced", replaceSignature + "1,5c\nx\n.\n", "x\n" + signature},
		{"twice at the same place", replaceSignature + "2a\nb\n.\n2a\na\n.\n", "line 1\nline 2\na\nb\nline 3\nline 4\nline 5\n" + signature},
		{"empty and dotted lines", replaceSignature + "1c\n\n..\n. \n.\n", "\n..\n. \nline 2\nline 3\nline 4\nline 5\n" + signature},
		{"line endings", replaceSignature + "1c\none\r\n.\n", "one\r\nline 2\nline 3\nline 4\nline 5\n" + signature},
		{"nothing", "", numbered(5) + "\n\n"},

		{"wrong order", "2d\n" + replaceSignature, ""},
		{"overlap", replaceSignature + "3,4d\n2,3d\n", ""},
		{"same line twice", replaceSignature + "3d\n3d\n", ""},
		{"line after the end", "8d\n", ""},
		{"range after the end", "7,8d\n", ""},
		{"append after the end", "8a\nx\n.\n", ""},
		{"line 0 deleted", replaceSignature + "0d\n", ""},
		{"range from line 0", replaceSignature + "0,2d\n", ""},
		{"backward range", replaceSignature + "3,2d\n", ""},
		{"range of one line", replaceSignature + "3,3d\n", ""},
		{"end used twice", "6,$d\n2,$d\n", ""},
		{"end with another command", "6,$c\nx\n.\n", ""},
		{"append after a range", replaceSignature + "1,2a\nx\n.\n", ""},
		{"negative line", replaceSignature + "-1d\n", ""},
		{"signed line", replaceSignature + "+1d\n", ""},
		{"line number that wraps to 1 in 32 bits", replaceSignature + "4294967297d\n", ""},
		{"line number that wraps to 1 in 64 bits", replaceSignature + "18446744073709551617d\n", ""},
		{"no line number", replaceSignature + "d\n", ""},
		{"no range end", replaceSignature + "1,d\n", ""},
		{"three numbers", replaceSignature + "1,2,3d\n", ""},
		{"unknown command", replaceSignature + "1s\n", ""},
		{"long command", replaceSignature + "1dd\n", ""},
		{"space", replaceSignature + "1 d\n", ""},
		{"empty command", replaceSignature + "\n1d\n", ""},
		{"no dot", replaceSignature + "1a\nx\n", ""},
		{"no new lines", replaceSignature + "1a\n.\n", ""},
		{"no new lines before another command", replaceSignature + "2a\n.\n1c\nx\n.\n", ""},
		{"nothing after a command", replaceSignature + "1a\n", ""},
		{"no line break at the end", replaceSignature + "1d", ""},
		{"no line break after the dot", replaceSignature + "1a\nx\n.", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := numbered(5)
			model, ok := modelEdScript(base+"\n\n", tc.commands)
			if ok != (tc.want != "") || model != tc.want {
				t.Fatalf("the test's own model returns %q, %t; want %q", model, ok, tc.want)
			}
			// A directory can make the hash of the result match, so the commands have to be
			// refused on their own.
			if got, err := applyEdScript(base+"\n\n", tc.commands); got != tc.want || (err == nil) != ok {
				t.Errorf("the commands give %q, %v; want %q", got, err, tc.want)
			}
			got, err := applyConsensusDiff(base, makeDiff(base, tc.want, tc.commands))
			if got != tc.want || (err == nil) != (tc.want != "") || err != nil && !errors.Is(err, ErrBadDiff) {
				t.Errorf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// TestApplyConsensusDiffHashes verifies that a diff is refused if either of its hashes
// does not match, whatever its commands do.
func TestApplyConsensusDiffHashes(t *testing.T) {
	base, commands := numbered(1), "2,$d\n0a\nzero\n.\n"
	want := "zero\nline 1\n"
	good := makeDiff(base, want, commands)
	if got, err := applyConsensusDiff(base, good); got != want || err != nil {
		t.Fatalf("got %q, %v", got, err)
	}
	header, rest, _ := strings.Cut(good, "\n")
	hashes, _, _ := strings.Cut(rest, "\n")
	for name, diff := range map[string]string{
		"for another consensus": makeDiff(numbered(6), want, commands),
		"another result":        makeDiff(base, want+"\n", commands),
		"no hashes":             header + "\n" + commands,
		"no hash line":          header + "\n",
		"one hash":              strings.Replace(good, hashes[:len("hash ")+65], "hash ", 1),
		"short hash":            strings.Replace(good, "hash ", "hash", 1),
		"not hexadecimal":       header + "\nhash " + strings.Repeat("g", 64) + hashes[len("hash ")+64:] + "\n" + commands,
		"long hash":             header + "\n" + hashes + "00\n" + commands,
	} {
		if got, err := applyConsensusDiff(base, diff); got != "" || !errors.Is(err, ErrBadDiff) {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}
}

func TestApplyConsensusDiffSize(t *testing.T) {
	base := strings.Repeat("x", maxConsensusBytes-1000) + "\ndirectory-signature "
	for size, ok := range map[int]bool{500: true, 5000: false} {
		added := strings.Repeat("y", size) + "\n"
		want := added + base + "\n\n"
		got, err := applyConsensusDiff(base, makeDiff(base, want, "0a\n"+added+".\n"))
		if (err == nil) != ok || ok && got != want {
			t.Errorf("%d bytes more: got %d bytes, %v", size, len(got), err)
		}
	}
}

// TestApplyConsensusDiffFromTor applies a diff made by a C Tor 0.4.9.18 authority of a
// test network. The result has to be what the same authority sent as a whole.
func TestApplyConsensusDiffFromTor(t *testing.T) {
	text := make(map[string]string)
	for _, name := range []string{"base", "diff", "full"} {
		data, err := os.ReadFile("testdata/consdiff-" + name + ".txt")
		if err != nil {
			t.Fatal(err)
		}
		text[name] = string(data)
	}
	signed, _ := signedContent(text["base"])
	if got, err := applyConsensusDiff(signed, text["diff"]); got != text["full"] || err != nil {
		t.Errorf("got %d bytes, %v; want %d bytes", len(got), err, len(text["full"]))
	}
}

// TestApplyConsensusDiffIsLinear verifies that large hostile diffs neither take long
// nor use much memory.
func TestApplyConsensusDiffIsLinear(t *testing.T) {
	const size = maxConsensusBytes / 4 // enough to notice, and quicker with -race
	base := numbered(size / 12)
	lines := size/12 + 2
	var deletes strings.Builder
	for i := lines; i > 0; i -= 2 {
		fmt.Fprintf(&deletes, "%dd\n", i)
	}
	for name, commands := range map[string]string{
		"many deletions":        deletes.String(),
		"many appended lines":   strings.Repeat("0a\n\n.\n", size/6),
		"no dot":                strings.Repeat("0a\nx\n.\n", 1000) + "0a\n" + strings.Repeat(".x\n", size/3),
		"many leading zeros":    strings.Repeat("0", size) + "1d\n",
		"only line breaks":      strings.Repeat("\n", size),
		"one line without end":  strings.Repeat("1", size),
		"one deletion of a lot": "1,$d\n",
	} {
		diff := makeDiff(base, "", commands)
		var start, end runtime.MemStats
		runtime.ReadMemStats(&start)
		_, _ = applyConsensusDiff(base, diff)
		runtime.ReadMemStats(&end)
		if used := end.TotalAlloc - start.TotalAlloc; used > 20*size {
			t.Errorf("%s: allocated %d MB", name, used>>20)
		}
	}
}

// TestApplyConsensusDiffRandom applies random diffs, as made by a directory, to random
// texts, and compares the result with that of the model.
func TestApplyConsensusDiffRandom(t *testing.T) {
	for range 2000 {
		n := rand.IntN(12)
		base, script := numbered(n), randomEdScript(n+2)
		want, ok := modelEdScript(base+"\n\n", script)
		if !ok {
			t.Fatalf("the model refuses %q", script)
		}
		if got, err := applyConsensusDiff(base, makeDiff(base, want, script)); got != want || err != nil {
			t.Fatalf("%q: got %q, %v; want %q", script, got, err, want)
		}
	}
}

// randomEdScript returns valid commands for a text with this many lines.
func randomEdScript(lines int) string {
	var b strings.Builder
	for left := lines; left > 0; left -= rand.IntN(3) {
		first := left - rand.IntN(min(left, 4))
		switch action := "acd"[rand.IntN(3)]; {
		case action == 'a':
			fmt.Fprintf(&b, "%da\n", left)
		case first == left:
			fmt.Fprintf(&b, "%d%c\n", first, action)
			left = first - 1
			if action == 'd' {
				continue
			}
		default:
			fmt.Fprintf(&b, "%d,%d%c\n", first, left, action)
			left = first - 1
			if action == 'd' {
				continue
			}
		}
		b.WriteString(strings.Repeat("new\n", 1+rand.IntN(3)) + ".\n")
	}
	return b.String()
}

func FuzzApplyConsensusDiff(f *testing.F) {
	f.Add(numbered(5), "6,$d\n5a\ndirectory-signature C D\nx\n.\n3,4c\nx\n.\n1d\n0a\ny\n.\n")
	f.Add(numbered(3), "4,$d\n2a\n.\n")
	f.Add(numbered(1), "2147483648d\n")
	f.Add("", "2d\n1,$d\n")
	f.Add("a\n\nb", makeDiff("a\n\nb", "", "1,$d\n"))
	f.Fuzz(func(t *testing.T, signed, commands string) {
		// As if it were a whole diff: what it gives, if anything, has the hash it names.
		if got, err := applyConsensusDiff(signed, commands); err == nil {
			checkResultHash(t, got, commands)
		}

		// The commands alone, and with the right hashes, give the result of the model.
		want, ok := modelEdScript(signed+"\n\n", commands)
		got, err := applyEdScript(signed+"\n\n", commands)
		if ok != (err == nil) || got != want {
			t.Fatalf("got %q, %v; want %q, %t", got, err, want, ok)
		}
		got, err = applyConsensusDiff(signed, makeDiff(signed, want, commands))
		if ok != (err == nil) || got != want {
			t.Fatalf("with hashes: got %q, %v; want %q, %t", got, err, want, ok)
		}
		if ok {
			checkResultHash(t, got, makeDiff(signed, want, commands))
		}
		if got, err := applyConsensusDiff(signed, makeDiff(signed, want+"x", commands)); err == nil {
			t.Fatalf("got %q although the hash of the result is wrong", got)
		}
	})
}

func checkResultHash(t *testing.T, result, diff string) {
	t.Helper()
	line, _, _ := strings.Cut(strings.TrimPrefix(diff, diffHeader), "\n")
	if words := strings.Fields(line); !strings.EqualFold(words[2], fmt.Sprintf("%x", sha3.Sum256([]byte(result)))) {
		t.Fatalf("the result does not have the hash in %q", line)
	}
}
