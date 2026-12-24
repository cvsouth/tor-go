package main

import (
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"sync/atomic"

	"github.com/cvsouth/tor-go/directory"
)

// The normal output often ends up in a file or in a bug report. The relays that the
// client used could then show who its guards are and which onion services it visited,
// so hideRelays takes them out of everything, also of errors. The debug log names
// them, but not the address of this computer or the bridges, which hideOwnAddress takes out.

// bridgeNames replaces what could tell others which bridges the user has. main sets it
// before anything is logged. It is nil if there are none. Tests replace it while clients
// from other tests may still log.
var bridgeNames atomic.Pointer[strings.Replacer]

var (
	// relayMark matches what may be an IPv4 address, a relay's identity or key in
	// hex, or an IPv6 address.
	relayMark = regexp.MustCompile(`\d{1,3}(\.\d{1,3}){3}(:\d+)?|[0-9A-Fa-f]{16,}|[0-9A-Fa-f]{0,4}(:[0-9A-Fa-f]{0,4}){2,7}`)
	// ownAddress matches the first half of "local->remote" in errors of package net.
	ownAddress = regexp.MustCompile(`[^\s>]+->`)
)

func hideRelays(text string) string {
	return relayMark.ReplaceAllStringFunc(hideOwnAddress(text), func(mark string) string {
		if strings.Count(mark, ":") > 1 { // Could also be a time
			if _, err := netip.ParseAddr(mark); err != nil {
				address, colon := strings.CutSuffix(mark, ":")
				if _, err := netip.ParseAddr(address); err != nil || !colon {
					return mark
				}
			}
		}
		if isLoopback(mark) {
			return mark
		}
		return "[relay]"
	})
}

// isLoopback reports whether mark is an address of this computer that no relay has,
// such as the one of the SOCKS proxy. It can have a port, or a colon from the text.
func isLoopback(mark string) bool {
	if addr, err := netip.ParseAddrPort(mark); err == nil {
		return addr.Addr().IsLoopback()
	}
	addr, err := netip.ParseAddr(mark)
	if err != nil {
		addr, _ = netip.ParseAddr(strings.TrimSuffix(mark, ":"))
	}
	return addr.IsLoopback()
}

func hideOwnAddress(text string) string {
	if names := bridgeNames.Load(); names != nil {
		text = names.Replace(text)
	}
	return ownAddress.ReplaceAllString(text, "")
}

// logOptions returns options for a log handler that passes all text through hide.
func logOptions(level slog.Level, hide func(string) string) *slog.HandlerOptions {
	return &slog.HandlerOptions{Level: level, ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if kind := a.Value.Kind(); kind == slog.KindString || kind == slog.KindAny {
			if text := a.Value.String(); hide(text) != text {
				a.Value = slog.StringValue(hide(text))
			}
		}
		return a
	}}
}

// cacheDir returns the directory in which the client keeps its guards and the
// consensus. If there is none, it returns "" and warns the user, as the client still
// works but protects them less.
func cacheDir(logger *slog.Logger) string {
	dir := directory.DefaultCacheDir()
	err := errors.New("there is no home directory")
	if dir != "" {
		err = os.MkdirAll(dir, 0700)
	}
	if err != nil {
		logger.Warn("cannot remember the entry guards, so every start uses new ones. "+
			"Each new guard is another chance that it belongs to someone who wants to find out who you are. "+
			"To prevent this, set HOME to a directory that this program can write to", "error", err)
		return ""
	}
	return dir
}
