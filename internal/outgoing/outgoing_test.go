package outgoing

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestReplace(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	works := func() bool {
		conn, err := TCP(&net.Dialer{Timeout: 10 * time.Second}, ln.Addr().String())
		if err == nil {
			_ = conn.Close()
		}
		return err == nil
	}

	var asked []string
	if !works() {
		t.Error("no connection before Replace")
	}
	restore := Replace(func(_ *net.Dialer, addr string) (net.Conn, error) {
		asked = append(asked, addr)
		return nil, errors.New("refused")
	})
	if works() || !slices.Equal(asked, []string{ln.Addr().String()}) {
		t.Errorf("connected in spite of Replace; the function was asked for %q", asked)
	}
	restore()
	if !works() {
		t.Error("no connection after restore")
	}
}

// waysOut matches what can send something to another computer, also by starting a program:
// imports, and names of a package or a value. net.Listen is among them because it looks up
// host names. noWayOut matches the exceptions.
var (
	waysOut = regexp.MustCompile(`^(net/(rpc|smtp|textproto)|log/syslog|os/exec|golang\.org/x/(net|sys)/.*|http\..*|` +
		`.*\.(Dial.*|Lookup.*|Resolve.*|DefaultResolver|ListenPacket|ListenUDP|ListenIP|ListenMulticastUDP|ListenUnixgram|File(Packet)?Conn|WriteTo(UDP|IP|Unix).*|WriteMsg.*)|` +
		`net\.Listen|os\.StartProcess|syscall\.(Connect|Socket|Send.*|.*Exec|StartProcess))$`)
	noWayOut = regexp.MustCompile(`^(http\.(ReadResponse|Response|Status.*|TimeFormat)|` +
		`stream\..*)$`) // through a circuit
)

// harmless has the uses of these names, by file, that are no way around TCP.
var harmless = map[string][]string{
	"cmd/tor-client/bridges.go": {"net.Dialer", "d.Dial", "program.Dial"}, // what TCP does with bridges
	"pt/dial.go":                {"net.Dialer", "d.Dial"},                 // to a program on this computer, see addMethod
	"link/link.go":              {"net.Dialer"},                           // for TCP
	"link/links.go":             {"ls.Dial"},                              // the one that a program can set
	"link/unsent_linux.go":      {"syscall.SendmsgN"},                     // writes to the connection that it gets
	"cmd/tor-client/routes.go":  {"net.DialUDP"},                          // to look for a route: that sends nothing

	"cmd/tor-client/listen.go": {"net.ListenUDP"},           // for DNS questions from this computer
	"socks/dns.go":             {"conn.WriteToUDPAddrPort"}, // the answers, only to this computer
	"socks/socks.go":           {"net.Listen"},              // at an IP address

	"cmd/tor-client/transports.go": {"os/exec"}, // to look for the programs that the user has set
	"pt/pt.go":                     {"os/exec"}, // starts them
}

// TestNobodyElseConnects looks through the source code for other ways to connect.
func TestNobodyElseConnects(t *testing.T) {
	root, files := filepath.Join("..", ".."), 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		switch name := filepath.Base(path); {
		case err != nil:
			return err
		case d.IsDir() && path != root && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "testdata" || name == "outgoing"):
			return fs.SkipDir // as go build does, except for this package
		case d.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go"):
			return nil
		}
		files++
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		return checkFile(t, path, harmless[filepath.ToSlash(rel)])
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 50 {
		t.Errorf("looked at %d files only", files)
	}
}

// checkFile reports the ways to connect in a file, except for those that are allowed there.
func checkFile(t *testing.T, path string, allowed []string) error {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		return err
	}
	for name, pos := range namesIn(file) {
		if waysOut.MatchString(name) && !noWayOut.MatchString(name) && !slices.Contains(allowed, name) {
			t.Errorf("%v: %s could go around package outgoing", fset.Position(pos), name)
		}
	}
	return nil
}

// namesIn returns what the file imports, and all names of the form x.Name, with one place
// of each. x is empty if it is not a name.
func namesIn(file *ast.File) map[string]token.Pos {
	names := make(map[string]token.Pos)
	for _, i := range file.Imports {
		path, _ := strconv.Unquote(i.Path.Value)
		names[path] = i.Pos()
	}
	ast.Inspect(file, func(n ast.Node) bool {
		if s, ok := n.(*ast.SelectorExpr); ok {
			x := ""
			switch before := s.X.(type) {
			case *ast.Ident:
				x = before.Name
			case *ast.SelectorExpr:
				x = before.Sel.Name
			}
			names[x+"."+s.Sel.Name] = s.Pos()
		}
		return true
	})
	return names
}
