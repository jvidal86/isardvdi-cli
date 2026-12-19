package sshkey

import (
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
)

// The same line as ssh-keygen -lf, for every key type it made.
func TestMatchesSSHKeygen(t *testing.T) {
	for _, v := range vectors {
		k, err := Parse(v[0])
		if err != nil {
			t.Errorf("%.30s: %v", v[0], err)
			continue
		}
		if k.String() != v[1] {
			t.Errorf("got  %q\nwant %q", k.String(), v[1])
		}
	}
}

func wire(parts ...[]byte) string {
	var b []byte
	for _, p := range parts {
		b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
		b = append(b, p...)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestRefused(t *testing.T) {
	pk := make([]byte, 32)
	good := wire([]byte("ssh-ed25519"), pk)
	if _, err := Parse("ssh-ed25519 " + good + " ok"); err != nil {
		t.Fatalf("a well-formed key refused: %v", err)
	}
	for name, line := range map[string]string{
		"bash test's fake key":     "ssh-ed25519 AAAA x",
		"type differs from blob":   "ssh-rsa " + good,
		"short ed25519 key":        "ssh-ed25519 " + wire([]byte("ssh-ed25519"), pk[:31]),
		"trailing bytes":           "ssh-ed25519 " + base64.StdEncoding.EncodeToString(append(mustDecode(good), 0)),
		"truncated length":         "ssh-ed25519 " + base64.StdEncoding.EncodeToString(mustDecode(good)[:20]),
		"unknown type":             "ssh-dss " + good,
		"private key header":       "-----BEGIN OPENSSH PRIVATE KEY-----",
		"no base64":                "ssh-ed25519",
		"bad base64":               "ssh-ed25519 !!!!",
		"ecdsa point not on curve": "ecdsa-sha2-nistp256 " + wire([]byte("ecdsa-sha2-nistp256"), []byte("nistp256"), append([]byte{4}, make([]byte, 64)...)),
		"ecdsa wrong curve":        "ecdsa-sha2-nistp256 " + wire([]byte("ecdsa-sha2-nistp256"), []byte("nistp384"), []byte{4}),
		"tiny rsa":                 "ssh-rsa " + wire([]byte("ssh-rsa"), []byte{1, 0, 1}, []byte{0x7f, 0xff}),
		"leading space":            " " + "ssh-ed25519 " + good,
		"option-like first field":  "-oProxyCommand=x " + good,
	} {
		if _, err := Parse(line); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Security keys: the key (or point) is followed by the application, "ssh:".
func TestSecurityKeys(t *testing.T) {
	ed := wire([]byte("sk-ssh-ed25519@openssh.com"), make([]byte, 32), []byte("ssh:"))
	if k, err := Parse("sk-ssh-ed25519@openssh.com " + ed + " yubi"); err != nil || k.String() != "256 "+k.Fingerprint()+" yubi (ED25519-SK)" {
		t.Errorf("sk-ed25519: %v %v", k, err)
	}
	// The P-256 base point: a valid point.
	g := mustDecode("BGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfU=")
	ec := wire([]byte("sk-ecdsa-sha2-nistp256@openssh.com"), []byte("nistp256"), g, []byte("ssh:"))
	if k, err := Parse("sk-ecdsa-sha2-nistp256@openssh.com " + ec); err != nil || k.String() != "256 "+k.Fingerprint()+" no comment (ECDSA-SK)" {
		t.Errorf("sk-ecdsa: %v %v", k, err)
	}
	if _, err := Parse("sk-ecdsa-sha2-nistp256@openssh.com " + wire([]byte("sk-ecdsa-sha2-nistp256@openssh.com"), []byte("nistp256"), g)); err == nil {
		t.Error("sk-ecdsa without its application accepted")
	}
	if _, err := Parse("sk-ssh-ed25519@openssh.com " + wire([]byte("sk-ssh-ed25519@openssh.com"), make([]byte, 32))); err == nil {
		t.Error("sk-ed25519 without its application accepted")
	}
}

func mustDecode(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func TestNoCommentSaysSo(t *testing.T) {
	k, err := Parse("ssh-ed25519 " + wire([]byte("ssh-ed25519"), make([]byte, 32)))
	if err != nil || !strings.Contains(k.String(), " no comment (ED25519)") {
		t.Errorf("%v %v", k, err)
	}
}
