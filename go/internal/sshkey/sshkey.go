// Package sshkey reads one OpenSSH public key line ("TYPE BASE64 [COMMENT]") and gives its
// fingerprint as 'ssh-keygen -lf' prints it, without running ssh-keygen (Windows may not have
// it, and the bash version only used it to check and show the key). Pure Go, no dependency.
package sshkey

import (
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strings"
)

// lineRe is the bash version's rule for a public key line: a known type, base64, an optional
// comment.
var lineRe = regexp.MustCompile(`^(ssh-(ed25519|rsa)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com) [A-Za-z0-9+/=]+( .*)?$`)

// ErrNotAKey: the line isn't an SSH public key this program knows.
var ErrNotAKey = errors.New("not an SSH public key")

// Key is a parsed public key.
type Key struct {
	Type    string // ssh-ed25519, ssh-rsa, ...
	Bits    int
	Comment string
	Blob    []byte // the decoded key
}

// Parse checks one public key line the way 'ssh-keygen -lf' would: its blob must decode, name
// the same type as the line, and hold a well-formed key of that type, with nothing after it.
func Parse(line string) (*Key, error) {
	if !lineRe.MatchString(line) {
		return nil, ErrNotAKey
	}
	f := strings.SplitN(line, " ", 3)
	blob, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		return nil, ErrNotAKey
	}
	k := &Key{Type: f[0], Blob: blob}
	if len(f) == 3 {
		k.Comment = strings.TrimSpace(f[2])
	}
	r := &reader{b: blob}
	if t := r.str(); string(t) != k.Type {
		return nil, ErrNotAKey
	}
	switch k.Type {
	case "ssh-ed25519":
		if len(r.str()) != 32 {
			return nil, ErrNotAKey
		}
		k.Bits = 256
	case "sk-ssh-ed25519@openssh.com":
		if len(r.str()) != 32 || len(r.str()) == 0 { // key, then the application ("ssh:")
			return nil, ErrNotAKey
		}
		k.Bits = 256
	case "ssh-rsa":
		e, n := r.mpint(), r.mpint()
		if e == nil || n == nil || e.Sign() <= 0 || n.Sign() <= 0 {
			return nil, ErrNotAKey
		}
		k.Bits = n.BitLen()
		if k.Bits < 1024 || k.Bits > 16384 { // ssh-keygen refuses these too
			return nil, ErrNotAKey
		}
	default: // ecdsa-sha2-nistpNNN, sk-ecdsa-sha2-nistp256@openssh.com
		curve := strings.TrimPrefix(strings.TrimSuffix(strings.TrimPrefix(k.Type, "sk-"), "@openssh.com"), "ecdsa-sha2-")
		if string(r.str()) != curve {
			return nil, ErrNotAKey
		}
		var c ecdh.Curve
		switch curve {
		case "nistp256":
			c, k.Bits = ecdh.P256(), 256
		case "nistp384":
			c, k.Bits = ecdh.P384(), 384
		case "nistp521":
			c, k.Bits = ecdh.P521(), 521
		default:
			return nil, ErrNotAKey
		}
		if _, err := c.NewPublicKey(r.str()); err != nil { // a point on the curve
			return nil, ErrNotAKey
		}
		if strings.HasPrefix(k.Type, "sk-") && len(r.str()) == 0 {
			return nil, ErrNotAKey
		}
	}
	if r.bad || len(r.b) != 0 {
		return nil, ErrNotAKey
	}
	return k, nil
}

// Fingerprint is "SHA256:" and the unpadded base64 of the blob's SHA-256.
func (k *Key) Fingerprint() string {
	s := sha256.Sum256(k.Blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(s[:])
}

// String is the line 'ssh-keygen -lf' prints: "256 SHA256:... comment (ED25519)".
func (k *Key) String() string {
	c := k.Comment
	if c == "" {
		c = "no comment"
	}
	var name string
	switch k.Type {
	case "ssh-ed25519":
		name = "ED25519"
	case "sk-ssh-ed25519@openssh.com":
		name = "ED25519-SK"
	case "ssh-rsa":
		name = "RSA"
	case "sk-ecdsa-sha2-nistp256@openssh.com":
		name = "ECDSA-SK"
	default:
		name = "ECDSA"
	}
	return fmt.Sprintf("%d %s %s (%s)", k.Bits, k.Fingerprint(), c, name)
}

// reader reads the SSH wire format (RFC 4251): uint32 length, then the bytes.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) str() []byte {
	if r.bad || len(r.b) < 4 {
		r.bad = true
		return nil
	}
	n := binary.BigEndian.Uint32(r.b)
	if uint64(n) > uint64(len(r.b)-4) {
		r.bad = true
		return nil
	}
	s := r.b[4 : 4+n]
	r.b = r.b[4+n:]
	return s
}

func (r *reader) mpint() *big.Int {
	s := r.str()
	if r.bad || len(s) == 0 || s[0]&0x80 != 0 { // empty or negative
		r.bad = true
		return nil
	}
	return new(big.Int).SetBytes(s)
}
