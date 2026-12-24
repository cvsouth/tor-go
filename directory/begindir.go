package directory

import (
	"bufio"
	"compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/internal/outgoing"
	"github.com/cvsouth/tor-go/stream"
)

// Limits on one directory request. A directory that stops sending is given up
// on after fetchIdleTimeout. It is not shorter because a connection that loses
// packets can stand still for some seconds, and what has arrived would be lost.
// One that keeps sending has fetchTimeout in all, which is enough for a 4 MB
// consensus at 7 KB/s.
const (
	fetchIdleTimeout = 20 * time.Second
	fetchTimeout     = 10 * time.Minute
	directTimeout    = 30 * time.Second // for a request without a circuit
	maxHeaderBytes   = 64 * 1024
)

// errFetchTimeout reports that a directory request ran into one of the limits.
var errFetchTimeout = errors.New("directory request timed out")

// FetchViaBeginDir fetches a resource from a Tor relay's directory port using
// a BEGIN_DIR stream over the given circuit. The circuit's last hop must support
// directory requests (e.g., an HSDir relay or a directory authority).
//
// urlPath is the HTTP path to request (e.g., "/tor/status-vote/current/consensus-microdesc").
// maxResponseBytes limits the response body size. The request fails if the
// directory sends nothing for 20 seconds or takes more than 10 minutes in all.
func FetchViaBeginDir(circ *circuit.Circuit, urlPath string, maxResponseBytes int) ([]byte, error) {
	return fetchViaBeginDir(circ, urlPath, heldConsensus{}, maxResponseBytes, time.Now().Add(fetchTimeout))
}

func fetchViaBeginDir(
	circ *circuit.Circuit, urlPath string, held heldConsensus, maxResponseBytes int, deadline time.Time,
) ([]byte, error) {
	if strings.ContainsAny(urlPath, "\r\n") {
		return nil, fmt.Errorf("invalid URL path: contains CRLF")
	}
	if maxResponseBytes <= 0 {
		return nil, fmt.Errorf("maxResponseBytes must be positive")
	}
	if circ == nil {
		return nil, fmt.Errorf("circuit is nil")
	}
	s, err := stream.BeginDirEarly(circ)
	if err != nil {
		return nil, fmt.Errorf("begin dir: %w", err)
	}
	defer func() { _ = s.Close() }()
	r := newTimedReader(s, deadline)
	defer r.timer.Stop()

	// urlPath is used verbatim — callers are trusted to provide valid URL paths (no encoding is applied).
	hops, addr := circ.LastRelay()
	var body []byte
	if err = r.write(httpRequest(urlPath, addr, hops > 1, held)); err == nil || errors.Is(err, io.ErrClosedPipe) {
		// Even if the stream is already over, a response or the reason is waiting to be read.
		body, err = readHTTPResponse(bufio.NewReader(r), urlPath, maxResponseBytes)
	} else {
		err = fmt.Errorf("write HTTP request: %w", err)
	}
	if r.expired.Err() != nil {
		// The timer has closed the stream, so err does not say what happened.
		return nil, fmt.Errorf("%w: %s", errFetchTimeout, shortPath(urlPath))
	}
	return body, err
}

// httpRequest formats a request for urlPath to a directory at addr, an address and
// port. It must be the same, byte for byte, as what C Tor sends (see
// directory_send_command there), or directories could tell the two apart. That
// includes no Accept-Encoding if the request is anonymous. The encodings are those
// of a C Tor without the optional lzma and zstd.
func httpRequest(urlPath, addr string, anonymous bool, held heldConsensus) []byte {
	request := fmt.Appendf(nil, "GET %s HTTP/1.0\r\nHost: %s\r\n", urlPath, strings.TrimSuffix(addr, ":80"))
	if !held.modifiedSince.IsZero() {
		request = held.modifiedSince.UTC().AppendFormat(request, "If-Modified-Since: "+http.TimeFormat+"\r\n")
	}
	if !anonymous {
		request = append(request, "Accept-Encoding: deflate, gzip, identity\r\n"...)
	}
	if held.hash != "" {
		request = fmt.Appendf(request, "X-Or-Diff-From-Consensus: %s\r\n", held.hash)
	}
	return append(request, "\r\n"...)
}

// statusError is an HTTP status that is not a success.
type statusError int

func (s statusError) Error() string { return fmt.Sprintf("HTTP %d", int(s)) }

// fetchDirect is FetchViaBeginDir without a circuit: it connects to the directory
// port at addr. It does not use net/http, whose requests name Go as the client.
func fetchDirect(addr, urlPath string, maxResponseBytes int) ([]byte, error) {
	deadline := time.Now().Add(directTimeout)
	conn, err := outgoing.TCP(&net.Dialer{Deadline: deadline}, addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if _, err := conn.Write(httpRequest(urlPath, addr, false, heldConsensus{})); err != nil {
		return nil, fmt.Errorf("write HTTP request: %w", err)
	}
	return readHTTPResponse(bufio.NewReader(conn), urlPath, maxResponseBytes)
}

// timedReader reads from a stream and closes it, which ends a blocked read,
// when nothing arrives for fetchIdleTimeout or when the deadline passes.
type timedReader struct {
	s        io.ReadWriteCloser
	deadline time.Time
	timer    *time.Timer
	expired  context.Context
}

func newTimedReader(s io.ReadWriteCloser, deadline time.Time) *timedReader {
	expired, expire := context.WithCancel(context.Background())
	r := &timedReader{s: s, deadline: deadline, expired: expired}
	r.timer = time.AfterFunc(r.wait(), func() {
		expire()
		_ = s.Close()
	})
	return r
}

// write writes p to the stream within the same limits. Closing the stream does not end a
// write that waits because the line to the relay is blocked, so that one goes on alone.
func (r *timedReader) write(p []byte) error {
	written := make(chan error, 1)
	go func() {
		_, err := r.s.Write(p)
		written <- err
	}()
	select {
	case err := <-written:
		return err
	case <-r.expired.Done():
		return errFetchTimeout
	}
}

func (r *timedReader) wait() time.Duration {
	return min(fetchIdleTimeout, time.Until(r.deadline))
}

func (r *timedReader) Read(p []byte) (int, error) {
	n, err := r.s.Read(p)
	r.timer.Reset(r.wait())
	return n, err
}

// readHTTPResponse reads and validates an HTTP response from r.
// It uses the stdlib http.ReadResponse for proper HTTP parsing (status codes,
// chunked transfer encoding, etc.) and limits the body to maxResponseBytes.
func readHTTPResponse(r *bufio.Reader, urlPath string, maxResponseBytes int) ([]byte, error) {
	// Defense-in-depth: validate maxResponseBytes here even though FetchViaBeginDir
	// also checks, because readHTTPResponse may be called by other internal callers
	// that bypass FetchViaBeginDir.
	if maxResponseBytes <= 0 {
		return nil, fmt.Errorf("maxResponseBytes must be positive")
	}
	// http.ReadResponse puts no limit of its own on the size of the headers.
	limited := &io.LimitedReader{R: r, N: maxHeaderBytes}
	resp, err := http.ReadResponse(bufio.NewReader(limited), nil)
	if err != nil {
		return nil, fmt.Errorf("read HTTP response: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	limited.N = math.MaxInt64 // the body has its own limit below

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%w from %s", statusError(resp.StatusCode), shortPath(urlPath))
	}

	content, err := decompress(resp)
	if err != nil {
		return nil, fmt.Errorf("read response body: %w", err)
	}
	body, err := io.ReadAll(io.LimitReader(content, int64(maxResponseBytes)+1))
	if err != nil {
		return nil, fmt.Errorf("read response body: %w", err)
	}
	if len(body) > maxResponseBytes {
		return nil, fmt.Errorf("response exceeded %d byte limit for %s", maxResponseBytes, shortPath(urlPath))
	}
	return body, nil
}

// shortPath returns urlPath for an error message. The path of a request for
// microdescriptors is up to 22 kB long.
func shortPath(urlPath string) string {
	const enough = 80
	if len(urlPath) > enough {
		return urlPath[:enough] + "..."
	}
	return urlPath
}

// decompress returns the body of resp without its Content-Encoding.
func decompress(resp *http.Response) (io.Reader, error) {
	switch encoding := resp.Header.Get("Content-Encoding"); encoding {
	case "", "identity":
		return resp.Body, nil
	case "deflate":
		return zlib.NewReader(resp.Body)
	case "gzip":
		return gzip.NewReader(resp.Body)
	default:
		return nil, fmt.Errorf("unknown content encoding %q", encoding)
	}
}
