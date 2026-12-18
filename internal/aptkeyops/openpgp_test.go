package aptkeyops

import (
	"bytes"
	"encoding/hex"
	"os"
	"reflect"
	"strings"
	"testing"
)

// Fixtures in testdata, made once with a throwaway gpg home (fingerprints
// as gpg --with-colons reported them):
//   - a.asc, a.gpg: RSA 2048 primary key A with an RSA encryption subkey
//   - b.asc: Ed25519 key B
//   - c.gpg: Ed25519 key C
//   - ab.kbx: a gpg keybox holding A and B
const (
	fprA    = "4E3C11D59A7E12D02B9B1B3B63FCBEDA0AF2AD71"
	fprASub = "1E7642E69D6BDFA985C623562B034C2DC8807902"
	fprB    = "A5CAECD5339B5BE8D07F00D83D2B44467514D275"
	fprC    = "D2303FCCFFA66D834ACD7C4100C9FD8DC8807228"
)

// rfcKey is RFC 9580's sample v4 Ed25519Legacy key (appendix A.3), whose
// fingerprint the RFC gives.
const rfcKey = `-----BEGIN PGP PUBLIC KEY BLOCK-----

xjMEU/NfCxYJKwYBBAHaRw8BAQdAPwmJlL3ZFu1AUxl5NOSofIBzOhKA1i+AEJku
Q+47JAY=
-----END PGP PUBLIC KEY BLOCK-----
`

const rfcFpr = "C959BDBAFA32A2F89A153B678CFDE12197965A9A"

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// binaryOf dearmors a fixture.
func binaryOf(t *testing.T, name string) []byte {
	t.Helper()
	b := fixture(t, name)
	if !isArmored(b) {
		return b
	}
	d, err := dearmor(b)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestFingerprints(t *testing.T) {
	for name, want := range map[string][]string{"a.asc": {fprA}, "a.gpg": {fprA}, "b.asc": {fprB}, "c.gpg": {fprC}} {
		kr, err := parseKeyring(fixture(t, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := kr.fprs(); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: fprs = %v, want %v", name, got, want)
		}
		if kr.armored != strings.HasSuffix(name, ".asc") {
			t.Errorf("%s: armored = %v", name, kr.armored)
		}
	}
	kr, _ := parseKeyring(fixture(t, "a.asc"))
	if !reflect.DeepEqual(kr.keys[0].subFprs, []string{fprASub}) {
		t.Errorf("subkeys = %v", kr.keys[0].subFprs)
	}
	kr, err := parseKeyring([]byte(rfcKey))
	if err != nil || len(kr.keys) != 1 || kr.keys[0].fpr != rfcFpr || kr.keys[0].version != 4 {
		t.Fatalf("RFC 9580 sample key = %+v, %v", kr, err)
	}
}

// ed25519Body is a hand-made v4 Ed25519Legacy public key packet body.
func ed25519Body(pub byte) []byte {
	b := []byte{4, 0x5f, 0x00, 0x00, 0x00, 22, 9, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01, 0x01, 0x07, 0x40}
	return append(b, bytes.Repeat([]byte{pub}, 32)...)
}

func TestPacketHeaders(t *testing.T) {
	body := ed25519Body(7)
	n := len(body)
	_, want, _ := keyFingerprint(body)
	long := append([]byte{0xC6, 0xFF, 0, 0, 0, byte(n)}, body...)
	forms := map[string][]byte{
		"new, one octet":   append([]byte{0xC6, byte(n)}, body...),
		"new, four octets": long,
		"old, one octet":   append([]byte{0x98, byte(n)}, body...),
		"old, two octets":  append([]byte{0x99, 0, byte(n)}, body...),
		"old, four octets": append([]byte{0x9A, 0, 0, 0, byte(n)}, body...),
		"old, to the end":  append([]byte{0x9B}, body...),
	}
	for name, b := range forms {
		kr, err := parseKeyring(b)
		if err != nil || len(kr.keys) != 1 || kr.keys[0].fpr != want {
			t.Errorf("%s: %+v, %v", name, kr.fprs(), err)
		}
		if !bytes.Equal(kr.binary(), b) {
			t.Errorf("%s: binary() changed the bytes", name)
		}
	}
	// A two-octet new-format length (192 to 8383 bytes): a user ID packet.
	uid := bytes.Repeat([]byte{'u'}, 300)
	two := append(append([]byte{}, forms["new, one octet"]...), 0xCD, byte((300-192)>>8+192), byte((300-192)&0xff))
	two = append(two, uid...)
	kr, err := parseKeyring(two)
	if err != nil || len(kr.keys[0].packets) != 2 || len(kr.keys[0].packets[1].body) != 300 {
		t.Fatalf("two-octet length: %v", err)
	}
	for name, b := range map[string][]byte{
		"partial length": append([]byte{0xC6, 0xE1}, body...),
		"runs past":      append([]byte{0xC6, byte(n + 5)}, body...),
		"not a packet":   []byte("hello"),
		"empty":          nil,
		"uid first":      append([]byte{0xCD, 1, 'u'}, forms["new, one octet"]...),
		"short key":      {0xC6, 2, 4, 0},
		"keybox":         fixture(t, "ab.kbx"),
	} {
		if _, err := parseKeyring(b); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	// A marker packet may come first.
	marked := append([]byte{0xCA, 3, 'P', 'G', 'P'}, forms["new, one octet"]...)
	if kr, err := parseKeyring(marked); err != nil || len(kr.lead) != 1 || !bytes.Equal(kr.binary(), marked) {
		t.Errorf("marker: %v", err)
	}
}

func TestNonV4Keys(t *testing.T) {
	body := ed25519Body(1)
	body[0] = 6
	kr, err := parseKeyring(append([]byte{0xC6, byte(len(body))}, body...))
	if err != nil || kr.keys[0].version != 6 || kr.keys[0].fpr != "" {
		t.Fatalf("v6 = %+v, %v", kr.keys, err)
	}
}

func TestArmor(t *testing.T) {
	bin := fixture(t, "a.gpg")
	armored := fixture(t, "a.asc")
	got, err := dearmor(armored)
	if err != nil || !bytes.Equal(got, bin) {
		t.Fatalf("dearmor(a.asc) differs from a.gpg: %v", err)
	}
	// Our armor round-trips and carries the same CRC-24 as gpg's.
	ours := armor(bin)
	back, err := dearmor(ours)
	if err != nil || !bytes.Equal(back, bin) {
		t.Fatalf("armor round trip: %v", err)
	}
	crcLine := func(b []byte) string {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "=") && len(l) == 5 {
				return l
			}
		}
		return ""
	}
	if crcLine(ours) == "" || crcLine(ours) != crcLine(armored) {
		t.Errorf("CRC %q, gpg's %q", crcLine(ours), crcLine(armored))
	}

	// A wrong checksum, a changed body, a missing end line.
	badCRC := strings.Replace(string(armored), crcLine(armored), "=AAAA", 1)
	if _, err := parseKeyring([]byte(badCRC)); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Errorf("bad CRC: %v", err)
	}
	lines := strings.Split(string(armored), "\n")
	l := []byte(lines[3])
	if l[10] == 'A' {
		l[10] = 'B'
	} else {
		l[10] = 'A'
	}
	lines[3] = string(l)
	if _, err := parseKeyring([]byte(strings.Join(lines, "\n"))); err == nil {
		t.Error("changed body parsed")
	}
	if _, err := parseKeyring([]byte(strings.Split(string(armored), "-----END")[0])); err == nil {
		t.Error("no end line parsed")
	}
	// Armor headers and CRLF line ends.
	withHeaders := strings.ReplaceAll(strings.Replace(string(armored), "\n\n", "\nComment: test\nVersion: x\n\n", 1), "\n", "\r\n")
	if kr, err := parseKeyring([]byte(withHeaders)); err != nil || kr.keys[0].fpr != fprA {
		t.Errorf("armor headers: %v", err)
	}
	// Two blocks in one file.
	two := string(armored) + string(fixture(t, "b.asc"))
	if kr, err := parseKeyring([]byte(two)); err != nil || !reflect.DeepEqual(kr.fprs(), []string{fprA, fprB}) {
		t.Errorf("two blocks: %v %v", kr.fprs(), err)
	}
}

func TestWithout(t *testing.T) {
	multi := append(append(append([]byte{}, fixture(t, "a.gpg")...), fixture(t, "c.gpg")...), binaryOf(t, "b.asc")...)
	kr, err := parseKeyring(multi)
	if err != nil || !reflect.DeepEqual(kr.fprs(), []string{fprA, fprC, fprB}) {
		t.Fatalf("multi = %v, %v", kr.fprs(), err)
	}
	rest, dropped := kr.without(map[string]bool{fprA: true, fprB: true})
	if !reflect.DeepEqual(dropped, []string{fprA, fprB}) || !bytes.Equal(rest.binary(), fixture(t, "c.gpg")) {
		t.Errorf("dropped %v, rest %v", dropped, rest.fprs())
	}
	// A subkey fingerprint takes out the key holding it.
	if _, dropped := kr.without(map[string]bool{fprASub: true}); !reflect.DeepEqual(dropped, []string{fprA}) {
		t.Errorf("by subkey dropped %v", dropped)
	}
	// An armored keyring stays armored.
	armoredMulti := armor(multi)
	akr, _ := parseKeyring(armoredMulti)
	arest, _ := akr.without(map[string]bool{fprA: true})
	enc := arest.encode()
	if !isArmored(enc) {
		t.Fatal("re-encoded keyring isn't armored")
	}
	back, err := parseKeyring(enc)
	if err != nil || !reflect.DeepEqual(back.fprs(), []string{fprC, fprB}) {
		t.Errorf("re-armored = %v, %v", back.fprs(), err)
	}
}

func TestMayHold(t *testing.T) {
	kbx := fixture(t, "ab.kbx")
	if !mayHold(kbx, map[string]bool{fprA: true}) {
		t.Error("keybox holding A: mayHold false")
	}
	if mayHold(kbx, map[string]bool{fprC: true}) {
		t.Error("keybox without C: mayHold true")
	}
	if !mayHold([]byte("key "+strings.ToLower(fprC)), map[string]bool{fprC: true}) {
		t.Error("hex fingerprint not found")
	}
	if _, err := hex.DecodeString(fprA); err != nil {
		t.Fatal(err)
	}
}
