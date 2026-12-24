package directory

import (
	"encoding/hex"
	"net/netip"
)

// DirAuthority represents a Tor directory authority with its identity and network info.
type DirAuthority struct {
	Nickname    string
	Address     string
	ORPort      uint16
	IPv6        netip.AddrPort // with the OR port for it; not valid if there is none
	V3Ident     string         // SHA-1 of the RSA key that certifies consensus signing keys, uppercase hex
	Fingerprint [20]byte       // SHA-1 of the relay's RSA identity key; a different key from V3Ident's
}

// DirAuthorities lists the 9 Tor directory authorities (from C Tor auth_dirs.inc, 2026-11-17,
// commit 1472b4cc). Serge is intentionally excluded: it is a bridge authority (no v3ident),
// not a directory authority.
var DirAuthorities = []DirAuthority{
	newDirAuthority("moria1", "128.31.0.39", 9201, "F533C81CEF0BC0267857C99B2F471ADF249FA232", "1A25C6358DB91342AA51720A5038B72742732498"),
	newDirAuthority("tor26", "217.196.147.77", 443, "2F3DF9CA0E5D36F2685A2DA67184EB8DCB8CBA8C", "FAA4BCA4A6AC0FB4CA2F8AD5A11D9E122BA894F6").withIPv6("[2a02:16a8:662:2203::1]:443"),
	newDirAuthority("dizum", "45.66.35.11", 443, "E8A9C45EDE6D711294FADF8E7951F4DE6CA56B58", "7EA6EAD6FD83083C538F44038BBFA077587DD755"),
	newDirAuthority("gabelmoo", "131.188.40.189", 443, "ED03BB616EB2F60BEC80151114BB25CEF515B226", "F2044413DAC2E02E3D6BCF4735A19BCA1DE97281").withIPv6("[2001:638:a000:4140::ffff:189]:443"),
	newDirAuthority("dannenberg", "193.23.244.244", 443, "0232AF901C31A04EE9848595AF9BB7620D4C5B2E", "7BE683E65D48141321C5ED92F075C55364AC7123").withIPv6("[2001:678:558:1000::244]:443"),
	newDirAuthority("maatuska", "91.223.231.13", 80, "49015F787433103580E3B66A1707A00E60F2D15B", "BD6A829255CB08E66FBE7D3748363586E46B3810").withIPv6("[2001:67c:8a4:1::13]:80"),
	newDirAuthority("longclaw", "199.58.81.140", 443, "23D15D965BC35114467363C165C4F724B64B4F66", "74A910646BCEEFBCD2E874FC1DC997430F968145"),
	newDirAuthority("faravahar", "216.218.219.41", 443, "70849B868D606BAECFB6128C5E3D782029AA394F", "E3E42D35F801C9D5AB23584E0025D56FE2B33396"),
	newDirAuthority("sekhmet", "204.13.164.118", 443, "E30CF7B3DFA63FBDC5FC9E46EC75C543AB6D7403", "27326CD9AF0C39259CFB383CAFC50F5CEB0D8906"),
}

func newDirAuthority(nickname, address string, orPort uint16, v3ident, fingerprint string) DirAuthority {
	var fp [20]byte
	b, err := hex.DecodeString(fingerprint)
	if err != nil || len(b) != len(fp) {
		panic("invalid fingerprint for " + nickname + ": " + fingerprint)
	}
	copy(fp[:], b)
	return DirAuthority{
		Nickname:    nickname,
		Address:     address,
		ORPort:      orPort,
		V3Ident:     v3ident,
		Fingerprint: fp,
	}
}

func (a DirAuthority) withIPv6(addr string) DirAuthority {
	a.IPv6 = netip.MustParseAddrPort(addr)
	return a
}
