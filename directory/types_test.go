package directory

import "testing"

func TestRelaySameFamily(t *testing.T) {
	const (
		listsA = "$0A00000000000000000000000000000000000000"
		listsB = "$0B00000000000000000000000000000000000000"
	)
	for _, tc := range []struct {
		name string
		a, b Relay
		want bool
	}{
		{"nothing declared", Relay{}, Relay{}, false},
		{"each lists the other", Relay{Family: []string{listsA, listsB}}, Relay{Family: []string{listsA}}, true},
		{"only one lists the other", Relay{Family: []string{listsB}}, Relay{Family: []string{listsB}}, false},
		{"shared family ID", Relay{FamilyIDs: []string{"x", "y"}}, Relay{FamilyIDs: []string{"y", "z"}}, true},
		{"different family IDs", Relay{FamilyIDs: []string{"x"}}, Relay{FamilyIDs: []string{"y"}}, false},
	} {
		tc.a.Identity, tc.b.Identity = [20]byte{0x0a}, [20]byte{0x0b}
		if got := tc.a.SameFamily(&tc.b); got != tc.want {
			t.Errorf("%s: SameFamily = %v, want %v", tc.name, got, tc.want)
		}
		if got := tc.b.SameFamily(&tc.a); got != tc.want {
			t.Errorf("%s: SameFamily the other way round = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestRelayAllowsPort(t *testing.T) {
	for _, tc := range []struct {
		policy string
		port   uint16
		want   bool
	}{
		{"accept 80,443", 443, true},
		{"accept 80,443", 81, false},
		{"accept 20-23,80", 20, true},
		{"accept 20-23,80", 23, true},
		{"accept 20-23,80", 24, false},
		{"accept 1-65535", 65535, true},
		{"reject 25,6881-6999", 25, false},
		{"reject 25,6881-6999", 6900, false},
		{"reject 25,6881-6999", 443, true},
		{"reject 1-65535", 80, false},
		{"reject 25,x", 443, false},
		{"accept 80,99999", 80, false},
		{"accept", 80, false},
		{"reject", 80, false},
		{"allow 80", 80, false},
	} {
		relay := Relay{ExitPolicy: tc.policy, Flags: RelayFlags{Exit: true}}
		if got := relay.AllowsPort(tc.port); got != tc.want {
			t.Errorf("policy %q: AllowsPort(%d) = %v, want %v", tc.policy, tc.port, got, tc.want)
		}
	}

	unknown := Relay{Flags: RelayFlags{Exit: true}}
	if unknown.AllowsIPv6Port(443) {
		t.Error("a relay whose policy for IPv6 is not known should allow no ports there")
	}
	if !unknown.AllowsPort(80) || !unknown.AllowsPort(443) || unknown.AllowsPort(22) {
		t.Error("with only the Exit flag known, a relay should allow the web ports and nothing else")
	}
	if (&Relay{}).AllowsPort(80) {
		t.Error("a relay with neither an exit policy nor the Exit flag should allow nothing")
	}
}
