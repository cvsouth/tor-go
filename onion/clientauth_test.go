package onion

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func noClientKey() *ecdh.PrivateKey { return nil }

func mustClientKey(t *testing.T, hexKey string) *ecdh.PrivateKey {
	t.Helper()
	key, err := ecdh.X25519().NewPrivateKey(mustDecodeHex(hexKey))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// TestDescriptorCookie uses the numbers of test_build_authorized_client in C Tor's
// src/test/test_hs_descriptor.c. They are for the service, which has the private half of the
// other key pair, but x25519 gives both sides the same secret.
func TestDescriptorCookie(t *testing.T) {
	const publicKey = "8c1298fa6050e372f8598f6deca32e27b0ad457741422c2629ebb132cf7fae37"
	key := mustClientKey(t, "d023b674d993a5c8446bd2ca97e9961149b3c0e88c7dc14e8777744dd3468d6a")
	subcred := [32]byte(bytes.Repeat([]byte{42}, 32))
	b64 := func(hexText string) string { return base64.RawStdEncoding.EncodeToString(mustDecodeHex(hexText)) }

	type lines = []string
	keyLine := "desc-auth-ephemeral-key " + b64(publicKey)
	clientLine := "auth-client " + b64("EC19B7FF4D2DDA13") + " " + b64("01010101010101010101010101010101") + " " + b64("B21222BE13F385F355BD07B2381F9F29")
	otherLine := "auth-client " + b64("EC19B7FF4D2DDA14") + " " + b64("01010101010101010101010101010101") + " " + b64("B21222BE13F385F355BD07B2381F9F29")
	const cookie, none, malformed = "07d087f1d8c68393721f6e70316d3b29", "", "malformed"
	for name, tc := range map[string]struct {
		lines lines
		want  string
	}{
		"only client":            {lines{"desc-auth-type x25519", keyLine, clientLine}, cookie},
		"one of several":         {lines{"desc-auth-type x25519", keyLine, otherLine, otherLine, clientLine, otherLine}, cookie},
		"padded base64":          {lines{keyLine + "=", strings.ReplaceAll(clientLine, " AQ", "  AQ") + "== more"}, cookie},
		"not among the clients":  {lines{keyLine, otherLine}, none},
		"no clients":             {lines{keyLine}, none},
		"other type":             {lines{"desc-auth-type x448", keyLine, clientLine}, malformed},
		"no type":                {lines{"desc-auth-type", keyLine, clientLine}, malformed},
		"no ephemeral key":       {lines{clientLine}, malformed},
		"empty ephemeral key":    {lines{"desc-auth-ephemeral-key", clientLine}, malformed},
		"short ephemeral key":    {lines{"desc-auth-ephemeral-key AAAA", clientLine}, malformed},
		"zero ephemeral key":     {lines{"desc-auth-ephemeral-key " + strings.Repeat("A", 43), clientLine}, malformed},
		"two ephemeral keys":     {lines{keyLine, keyLine, clientLine}, malformed},
		"client without cookie":  {lines{keyLine, clientLine, "auth-client AAAAAAAAAAA AAAAAAAAAAAAAAAAAAAAAA"}, malformed},
		"client with a short id": {lines{keyLine, clientLine, strings.Replace(clientLine, " ", " AAAA ", 1)}, malformed},
		"client not in base64":   {lines{keyLine, clientLine, strings.Replace(clientLine, "AQ", "!!", 1)}, malformed},
	} {
		got, err := descriptorCookie(strings.Join(tc.lines, "\n")+"\n\x00\x00", key, subcred)
		if (err != nil) != (tc.want == malformed) || err == nil && hex.EncodeToString(got) != tc.want {
			t.Errorf("%s: got %x, %v; want %s", name, got, err, tc.want)
		}
	}
}

// TestAuthorizedDescriptorGenuine opens a descriptor that C Tor made for certain clients.
// It and the keys are from Arti's crates/tor-netdoc, testdata/hsdesc2.txt and
// src/doc/hsdesc.rs.
func TestAuthorizedDescriptorGenuine(t *testing.T) {
	raw, err := os.ReadFile("testdata/hsdesc2.txt")
	if err != nil {
		t.Fatal(err)
	}
	service, err := DecodeOnion("paozpdhgz2okvc6kgbxvh2bnfsmt4xergrtcl4obkhopyvwxkpjzvoad.onion")
	if err != nil {
		t.Fatal(err)
	}
	validAt := time.Date(2023, 2, 9, 12, 0, 0, 0, time.UTC)
	blinded, err := BlindPublicKey(service, TimePeriod(validAt, defaultTimePeriodLength), defaultTimePeriodLength)
	if err != nil {
		t.Fatal(err)
	}
	outer, err := ParseDescriptorOuter(string(raw), blinded, validAt)
	if err != nil {
		t.Fatal(err)
	}
	subcred := Subcredential(service, blinded)

	key := mustClientKey(t, "90F2D60F917F2423F0989CE9979639435A5B01CF7AB3E0A1B900BEB892BAE443")
	points, err := decryptDescriptor(outer, blinded, subcred, func() *ecdh.PrivateKey { return key })
	if err != nil || len(points) != 3 {
		t.Errorf("right key: %d introduction points, %v; want 3", len(points), err)
	}
	if _, err := decryptDescriptor(outer, blinded, subcred, func() *ecdh.PrivateKey { return simClientKey(t) }); !errors.Is(err, ErrWrongClientKey) {
		t.Errorf("wrong key: %v", err)
	}
	if _, err := DecryptAndParseDescriptor(outer, blinded, subcred); !errors.Is(err, ErrNeedsClientKey) {
		t.Errorf("no key: %v", err)
	}
	// The subcredential is in the keys of the first layer too, so that is another matter.
	if _, err := DecryptAndParseDescriptor(outer, blinded, [32]byte{}); err == nil || errors.Is(err, ErrNeedsClientKey) {
		t.Errorf("wrong subcredential: %v", err)
	}
}

// checkFails checks that a connection fails with an error that wraps want.
func (c *clientTest) checkFails(isolation string, want error) {
	c.Helper()
	if conn, err := c.Connect(c.svc.addr, 80, isolation); !errors.Is(err, want) {
		if err == nil {
			_ = conn.Close()
		}
		c.Errorf("the error is %v, want %v", err, want)
	}
	synctest.Wait()
}

func TestClientKey(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		alice, bob := simClientKey(t), simClientKey(t)
		c.svc.clients = []*ecdh.PublicKey{simClientKey(t).PublicKey(), alice.PublicKey()}
		var key *ecdh.PrivateKey

		// As with C Tor, one HSDir is asked and nothing else happens.
		c.checkFails("", ErrNeedsClientKey)
		c.checkNetwork(0, 1)
		c.ClientKey = func(service [32]byte) *ecdh.PrivateKey {
			if want, _ := DecodeOnion(c.svc.addr); service != want {
				t.Errorf("asked for the key for %x, want %x", service, want)
			}
			return key
		}
		c.checkFails("", ErrNeedsClientKey)
		key = bob
		c.checkFails("", ErrWrongClientKey)
		c.checkNetwork(0, 3)
		c.checkOpen(0)

		// The next connection uses a key that was not there before. It is for all tokens,
		// but they still share nothing.
		key = alice
		for i, isolation := range []string{"", "a"} {
			conn := c.connect(isolation)
			c.checkWorks(conn, "hello")
			_ = conn.Close()
			c.checkNetwork(1+i, 4+i)
		}
	})
}

// TestClientKeyNotNeeded checks that a service that lets in everybody cannot find out about
// a key, even if it has a line for that client which leads nowhere.
func TestClientKeyNotNeeded(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		key := simClientKey(t)
		c.ClientKey = func([32]byte) *ecdh.PrivateKey {
			t.Error("the key was asked for")
			return key
		}
		c.svc.clients = []*ecdh.PublicKey{key.PublicKey()}
		lines, _ := c.svc.authLines(t)
		c.network.hsdir = func(int) string {
			middle := lines + "encrypted\n" + c.svc.encryptLayer(t, c.svc.introText(), "hsdir-encrypted-data")
			return c.svc.signDescriptor(c.svc.outerLayer(t, c.svc.signingCert(), middle))
		}
		conn := c.connect("")
		c.checkWorks(conn, "hello")
		_ = conn.Close()
	})
}

// TestClientKeyChanges has a service change its mind about whom to let in while a client is
// connected. Streams that are open go on. The client finds out when it needs the next
// descriptor.
func TestClientKeyChanges(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		key := simClientKey(t)
		c.ClientKey = func([32]byte) *ecdh.PrivateKey { return key }
		// replace makes the service change its descriptor and its introduction points.
		replace := func(clients ...*ecdh.PublicKey) {
			c.svc.clients = clients
			c.svc.revision++
			for i := range c.svc.intros {
				c.svc.intros[i] = newSimIntro(t, fmt.Sprintf("10.%d.0.%d", c.svc.revision, i+1))
			}
			current := fmt.Sprintf("10.%d.0.", c.svc.revision)
			c.network.build = func(addr string) error {
				if addr == "" || strings.HasPrefix(addr, "10.1.0.") || strings.HasPrefix(addr, current) {
					return nil
				}
				return errors.New("no longer an introduction point")
			}
			c.network.destroyCircuits()
			synctest.Wait()
		}

		conn := c.connect("")
		c.checkWorks(conn, "anybody can visit")
		c.svc.clients = []*ecdh.PublicKey{simClientKey(t).PublicKey()}
		c.checkWorks(conn, "still connected")
		_ = conn.Close()

		replace(simClientKey(t).PublicKey())
		c.checkFails("", ErrWrongClientKey)
		replace(key.PublicKey())
		conn = c.connect("")
		c.checkWorks(conn, "let in")
		_ = conn.Close()

		// The HSDirs that are asked first cannot bring back an older descriptor.
		c.svc.clients = []*ecdh.PublicKey{simClientKey(t).PublicKey()}
		c.svc.revision--
		old := c.svc.descriptor(t)
		c.svc.revision++
		asked := c.network.hsdirs
		c.network.hsdir = func(n int) string {
			if n <= asked+3 {
				return old
			}
			return c.svc.descriptor(t)
		}
		replace()
		conn = c.connect("")
		c.checkWorks(conn, "anybody can visit again")
		_ = conn.Close()
	})
}

// TestClientKeyIsNotLogged checks that the log and the errors name neither the service nor
// the key.
func TestClientKeyIsNotLogged(t *testing.T) {
	testClient(t, 3, func(c *clientTest) {
		var log bytes.Buffer
		c.logger = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
		right, wrong := simClientKey(t), simClientKey(t)
		c.svc.clients = []*ecdh.PublicKey{right.PublicKey()}
		connect := func(key *ecdh.PrivateKey) {
			c.ClientKey = func([32]byte) *ecdh.PrivateKey { return key }
			conn, err := c.Connect(c.svc.addr, 80, "")
			fmt.Fprintln(&log, "result", err)
			if err == nil {
				_ = conn.Close()
			}
			synctest.Wait()
		}
		connect(nil)
		connect(wrong)
		c.network.hsdir = func(int) string { // Malformed only for clients that need a key
			lines, cookie := c.svc.authLines(t)
			middle := strings.ReplaceAll(lines, "auth-client ", "auth-client A") + "encrypted\n" + c.svc.encryptLayer(t, c.svc.introText(), "hsdir-encrypted-data", cookie...)
			return c.svc.signDescriptor(c.svc.outerLayer(t, c.svc.signingCert(), middle))
		}
		connect(right)
		c.network.hsdir = nil
		connect(right)

		text := log.String()
		if strings.Count(text, "result <nil>") != 1 || !strings.Contains(text, "malformed auth-client") {
			t.Errorf("the log does not cover all cases:\n%s", text)
		}
		pubkey, _ := DecodeOnion(c.svc.addr)
		for _, secret := range [][]byte{pubkey[:], c.svc.blinded[:], right.Bytes(), right.PublicKey().Bytes(), wrong.Bytes(), wrong.PublicKey().Bytes()} {
			for _, s := range []string{hex.EncodeToString(secret), base64.StdEncoding.EncodeToString(secret)[:40], base32.StdEncoding.EncodeToString(secret)[:50], strings.Trim(fmt.Sprintf("%d", secret), "[]")} {
				if strings.Contains(strings.ToLower(text), strings.ToLower(s)) {
					t.Errorf("the log contains %s:\n%s", s, text)
				}
			}
		}
	})
}
