package aptkeyops

import (
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// The OpenPGP subset apt keyrings need (RFC 4880 and RFC 9580): armor,
// packet framing, and splitting a keyring into transferable public keys at
// each primary key packet. Nothing here verifies signatures; it only finds
// which keys a file holds, by v4 fingerprint.

const (
	tagPublicKey    = 6
	tagMarker       = 10
	tagPublicSubkey = 14

	armorBegin = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
	armorEnd   = "-----END PGP PUBLIC KEY BLOCK-----"
)

// packet is one OpenPGP packet with its raw bytes (header and body).
type packet struct {
	tag  int
	body []byte
	raw  []byte
}

// pgpKey is one transferable public key: a primary key packet and the
// packets after it up to the next primary key.
type pgpKey struct {
	// version of the primary key packet (4, or 3, 5, 6 ...).
	version int
	// fpr is the v4 fingerprint as 40 uppercase hex digits, "" for other
	// versions.
	fpr string
	// subFprs are the v4 fingerprints of its subkeys.
	subFprs []string
	packets []packet
}

// raw is the key's bytes as they were in the file.
func (k pgpKey) raw() []byte {
	var b []byte
	for _, p := range k.packets {
		b = append(b, p.raw...)
	}
	return b
}

// hasAny reports whether the key's primary key or one of its subkeys has
// one of the fingerprints.
func (k pgpKey) hasAny(fprs map[string]bool) bool {
	if fprs[k.fpr] && k.fpr != "" {
		return true
	}
	for _, s := range k.subFprs {
		if fprs[s] {
			return true
		}
	}
	return false
}

// keyring is a parsed keyring file: packets before the first primary key
// (only marker packets are allowed there) and its keys.
type keyring struct {
	armored bool
	lead    []packet
	keys    []pgpKey
}

// fprs lists the primary key fingerprints.
func (r keyring) fprs() []string {
	out := make([]string, 0, len(r.keys))
	for _, k := range r.keys {
		out = append(out, k.fpr)
	}
	return out
}

// has reports whether the keyring holds a primary key with fingerprint fpr.
func (r keyring) has(fpr string) bool {
	for _, k := range r.keys {
		if k.fpr == fpr {
			return true
		}
	}
	return false
}

// without returns the binary keyring without the keys holding one of the
// fingerprints, and the primary fingerprints of the keys it dropped.
func (r keyring) without(fprs map[string]bool) (rest keyring, dropped []string) {
	rest = keyring{armored: r.armored, lead: r.lead}
	for _, k := range r.keys {
		if k.hasAny(fprs) {
			dropped = append(dropped, k.fpr)
			continue
		}
		rest.keys = append(rest.keys, k)
	}
	return rest, dropped
}

// binary is the keyring's packets as bytes.
func (r keyring) binary() []byte {
	var b []byte
	for _, p := range r.lead {
		b = append(b, p.raw...)
	}
	for _, k := range r.keys {
		b = append(b, k.raw()...)
	}
	return b
}

// encode is the keyring in the form it was read: armored or binary.
func (r keyring) encode() []byte {
	if r.armored {
		return armor(r.binary())
	}
	return r.binary()
}

// parseKeyring reads an armored or binary keyring file.
func parseKeyring(data []byte) (keyring, error) {
	armored := isArmored(data)
	if armored {
		var err error
		if data, err = dearmor(data); err != nil {
			return keyring{}, err
		}
	}
	pkts, err := parsePackets(data)
	if err != nil {
		return keyring{}, err
	}
	r := keyring{armored: armored}
	for _, p := range pkts {
		switch {
		case p.tag == tagPublicKey:
			k := pgpKey{packets: []packet{p}}
			k.version, k.fpr, err = keyFingerprint(p.body)
			if err != nil {
				return keyring{}, err
			}
			r.keys = append(r.keys, k)
		case len(r.keys) == 0:
			if p.tag != tagMarker {
				return keyring{}, fmt.Errorf("packet type %d before the first public key", p.tag)
			}
			r.lead = append(r.lead, p)
		default:
			k := &r.keys[len(r.keys)-1]
			if p.tag == tagPublicSubkey {
				_, fpr, err := keyFingerprint(p.body)
				if err != nil {
					return keyring{}, err
				}
				if fpr != "" {
					k.subFprs = append(k.subFprs, fpr)
				}
			}
			k.packets = append(k.packets, p)
		}
	}
	if len(r.keys) == 0 {
		return keyring{}, errors.New("no public key")
	}
	return r, nil
}

// keyFingerprint returns a public key packet's version and, for v4, its
// fingerprint: SHA-1 over 0x99, the body's two-byte length and the body.
func keyFingerprint(body []byte) (int, string, error) {
	if len(body) < 6 {
		return 0, "", errors.New("short public key packet")
	}
	v := int(body[0])
	if v != 4 {
		return v, "", nil
	}
	if len(body) > 0xffff {
		return 0, "", errors.New("public key packet too long")
	}
	h := sha1.New()
	h.Write([]byte{0x99, byte(len(body) >> 8), byte(len(body))})
	h.Write(body)
	return v, strings.ToUpper(hex.EncodeToString(h.Sum(nil))), nil
}

// parsePackets splits binary OpenPGP data into packets, old and new
// format. Partial body lengths aren't used by key packets and are refused.
func parsePackets(data []byte) ([]packet, error) {
	var out []packet
	for i := 0; i < len(data); {
		start := i
		hdr := data[i]
		if hdr&0x80 == 0 {
			return nil, fmt.Errorf("not an OpenPGP packet at byte %d", i)
		}
		i++
		var tag, n int
		if hdr&0x40 != 0 {
			tag = int(hdr & 0x3f)
			if i >= len(data) {
				return nil, errors.New("truncated packet header")
			}
			o1 := int(data[i])
			switch {
			case o1 < 192:
				n, i = o1, i+1
			case o1 < 224:
				if i+1 >= len(data) {
					return nil, errors.New("truncated packet header")
				}
				n, i = (o1-192)<<8+int(data[i+1])+192, i+2
			case o1 == 255:
				if i+4 >= len(data) {
					return nil, errors.New("truncated packet header")
				}
				n, i = int(data[i+1])<<24|int(data[i+2])<<16|int(data[i+3])<<8|int(data[i+4]), i+5
			default:
				return nil, errors.New("partial body length in a key packet")
			}
		} else {
			tag = int(hdr>>2) & 0x0f
			switch hdr & 3 {
			case 0:
				if i >= len(data) {
					return nil, errors.New("truncated packet header")
				}
				n, i = int(data[i]), i+1
			case 1:
				if i+1 >= len(data) {
					return nil, errors.New("truncated packet header")
				}
				n, i = int(data[i])<<8|int(data[i+1]), i+2
			case 2:
				if i+3 >= len(data) {
					return nil, errors.New("truncated packet header")
				}
				n, i = int(data[i])<<24|int(data[i+1])<<16|int(data[i+2])<<8|int(data[i+3]), i+4
			default:
				n = len(data) - i
			}
		}
		if n < 0 || n > len(data)-i {
			return nil, fmt.Errorf("packet at byte %d runs past the end", start)
		}
		out = append(out, packet{tag: tag, body: data[i : i+n], raw: data[start : i+n]})
		i += n
	}
	if len(out) == 0 {
		return nil, errors.New("no OpenPGP packets")
	}
	return out, nil
}

// isArmored reports whether data starts with an ASCII-armored public key
// block.
func isArmored(data []byte) bool {
	return bytes.HasPrefix(bytes.TrimLeft(data, " \t\r\n"), []byte(armorBegin))
}

// dearmor decodes every public key block in armored data, checking each
// block's CRC-24 when it has one.
func dearmor(data []byte) ([]byte, error) {
	var out []byte
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	blocks := 0
	for i := 0; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) != armorBegin {
			continue
		}
		blocks++
		i++
		// Armor headers end at the first blank line.
		for ; i < len(lines) && strings.TrimSpace(lines[i]) != ""; i++ {
			if !strings.Contains(lines[i], ": ") {
				// No headers at all: the body starts here.
				break
			}
		}
		var body strings.Builder
		crc := ""
		ended := false
		for ; i < len(lines); i++ {
			l := strings.TrimSpace(lines[i])
			switch {
			case l == armorEnd:
				ended = true
			case l == "":
				continue
			case strings.HasPrefix(l, "=") && len(l) == 5:
				crc = l[1:]
				continue
			default:
				body.WriteString(l)
				continue
			}
			break
		}
		if !ended {
			return nil, errors.New("armored key block has no end line")
		}
		b, err := base64.StdEncoding.DecodeString(body.String())
		if err != nil {
			return nil, fmt.Errorf("armored key block: %w", err)
		}
		if crc != "" {
			want, err := base64.StdEncoding.DecodeString(crc)
			if err != nil || len(want) != 3 {
				return nil, errors.New("armored key block has a malformed checksum")
			}
			got := crc24(b)
			if want[0] != byte(got>>16) || want[1] != byte(got>>8) || want[2] != byte(got) {
				return nil, errors.New("armored key block fails its checksum")
			}
		}
		out = append(out, b...)
	}
	if blocks == 0 {
		return nil, errors.New("no armored public key block")
	}
	return out, nil
}

// armor encodes binary key data as one armored public key block with a
// CRC-24.
func armor(b []byte) []byte {
	var out strings.Builder
	out.WriteString(armorBegin + "\n\n")
	enc := base64.StdEncoding.EncodeToString(b)
	for len(enc) > 64 {
		out.WriteString(enc[:64] + "\n")
		enc = enc[64:]
	}
	if enc != "" {
		out.WriteString(enc + "\n")
	}
	c := crc24(b)
	out.WriteString("=" + base64.StdEncoding.EncodeToString([]byte{byte(c >> 16), byte(c >> 8), byte(c)}) + "\n")
	out.WriteString(armorEnd + "\n")
	return []byte(out.String())
}

// crc24 is the OpenPGP armor checksum (RFC 4880, 6.1).
func crc24(b []byte) uint32 {
	crc := uint32(0xB704CE)
	for _, c := range b {
		crc ^= uint32(c) << 16
		for i := 0; i < 8; i++ {
			crc <<= 1
			if crc&0x1000000 != 0 {
				crc ^= 0x1864CFB
			}
		}
	}
	return crc & 0xFFFFFF
}
