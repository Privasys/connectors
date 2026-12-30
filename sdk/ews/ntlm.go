// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package ews

// NTLMv2 (MS-NLMP), the client side, because it is what an Exchange server
// accepts out of the box: its web services come with Windows authentication
// on and Basic off.
//
// Only version 2, never an older response, whatever the server offers: a
// server that sends no target information cannot be answered with version 2
// and is refused. Every answer carries the TLS channel binding (RFC 5929
// tls-server-end-point), which ties it to the certificate this connection
// saw: a server that checks it (Extended Protection, on by default from
// Exchange 2019 CU14) refuses an answer relayed through someone else's TLS.
//
// Signing and sealing are not negotiated. The transport is TLS.

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4" //nolint:staticcheck // MS-NLMP names it; there is no other NT hash
)

const (
	flagUnicode         = 0x00000001
	flagRequestTarget   = 0x00000004
	flagNTLM            = 0x00000200
	flagAlwaysSign      = 0x00008000
	flagExtendedSession = 0x00080000
	flagTargetInfo      = 0x00800000
	flag128             = 0x20000000

	clientFlags = flagUnicode | flagRequestTarget | flagNTLM | flagAlwaysSign |
		flagExtendedSession | flagTargetInfo | flag128
)

// The attribute ids of the target information (MS-NLMP 2.2.2.1).
const (
	avEOL        = 0
	avFlags      = 6
	avTimestamp  = 7
	avTargetName = 9
	avChannel    = 10

	avFlagMIC = 0x2
)

var ntlmSignature = []byte("NTLMSSP\x00")

var errNTLM = errors.New("the server's NTLM challenge is malformed")

// negotiateMessage opens the handshake.
func negotiateMessage() []byte {
	m := make([]byte, 32)
	copy(m, ntlmSignature)
	binary.LittleEndian.PutUint32(m[8:], 1)
	binary.LittleEndian.PutUint32(m[12:], clientFlags)
	return m
}

type avPair struct {
	id    uint16
	value []byte
}

type challenge struct {
	raw    []byte
	flags  uint32
	server [8]byte
	info   []avPair
}

func parseChallenge(raw []byte) (challenge, error) {
	if len(raw) < 48 || !bytes.Equal(raw[:8], ntlmSignature) || binary.LittleEndian.Uint32(raw[8:]) != 2 {
		return challenge{}, errNTLM
	}
	c := challenge{raw: raw, flags: binary.LittleEndian.Uint32(raw[20:])}
	copy(c.server[:], raw[24:32])
	n, off := int(binary.LittleEndian.Uint16(raw[40:])), int(binary.LittleEndian.Uint32(raw[44:]))
	if n == 0 || off < 48 || off > len(raw) || n > len(raw)-off {
		return challenge{}, errors.New("the server sent no NTLM target information, so only an obsolete NTLM version could answer it, and this service does not speak one")
	}
	info, ended := raw[off:off+n], false
	for len(info) >= 4 {
		id, l := binary.LittleEndian.Uint16(info), int(binary.LittleEndian.Uint16(info[2:]))
		if id == avEOL {
			ended = true
			break
		}
		if l > len(info)-4 {
			return challenge{}, errNTLM
		}
		c.info = append(c.info, avPair{id, info[4 : 4+l]})
		info = info[4+l:]
	}
	if !ended {
		return challenge{}, errNTLM
	}
	return c, nil
}

func (c challenge) av(id uint16) []byte {
	for _, p := range c.info {
		if p.id == id {
			return p.value
		}
	}
	return nil
}

// ntlmInput is what one answer is made of. now and nonce are the two values
// a test pins.
type ntlmInput struct {
	domain, user, password string
	host                   string // for the target name, HTTP/<host>
	binding                []byte // the MD5 of the channel bindings, nil for none
	now                    time.Time
	nonce                  [8]byte
}

// authenticateMessage answers a challenge.
func authenticateMessage(negotiate []byte, c challenge, in ntlmInput) []byte {
	stamp := c.av(avTimestamp)
	withMIC := len(stamp) == 8
	if !withMIC {
		stamp = filetime(in.now)
	}
	var info []byte
	add := func(id uint16, v []byte) {
		info = binary.LittleEndian.AppendUint16(info, id)
		info = binary.LittleEndian.AppendUint16(info, uint16(len(v)))
		info = append(info, v...)
	}
	flags := uint32(0)
	for _, p := range c.info {
		switch p.id {
		case avFlags:
			if len(p.value) == 4 {
				flags = binary.LittleEndian.Uint32(p.value)
			}
		case avTargetName, avChannel: // ours to say
		default:
			add(p.id, p.value)
		}
	}
	if withMIC {
		flags |= avFlagMIC
	}
	if flags != 0 {
		add(avFlags, binary.LittleEndian.AppendUint32(nil, flags))
	}
	if in.binding != nil {
		add(avChannel, in.binding)
	}
	if in.host != "" {
		add(avTargetName, utf16le("HTTP/"+in.host))
	}
	add(avEOL, nil)

	key := ntowfv2(in.domain, in.user, in.password)
	nt, session := ntlmv2Response(key, c.server, in.nonce, stamp, info)
	lm := make([]byte, 24) // zero when the server sends a time (MS-NLMP 3.1.5.1.2)
	if !withMIC {
		lm = append(hmacMD5(key, c.server[:], in.nonce[:]), in.nonce[:]...)
	}

	const header = 88 // fixed fields, the version left zero, and the MIC
	msg := make([]byte, header)
	copy(msg, ntlmSignature)
	binary.LittleEndian.PutUint32(msg[8:], 3)
	field := func(at int, v []byte) {
		binary.LittleEndian.PutUint16(msg[at:], uint16(len(v)))
		binary.LittleEndian.PutUint16(msg[at+2:], uint16(len(v)))
		binary.LittleEndian.PutUint32(msg[at+4:], uint32(len(msg)))
		msg = append(msg, v...)
	}
	field(28, utf16le(in.domain))
	field(36, utf16le(in.user))
	field(44, nil) // workstation: not the server's business
	field(12, lm)
	field(20, nt)
	field(52, nil) // no session key: nothing is signed or sealed
	binary.LittleEndian.PutUint32(msg[60:], clientFlags&c.flags|flagUnicode|flagNTLM)
	if withMIC {
		copy(msg[72:88], hmacMD5(session, negotiate, c.raw, msg))
	}
	return msg
}

// ntowfv2 is the NTLMv2 key: MS-NLMP 3.3.2.
func ntowfv2(domain, user, password string) []byte {
	h := md4.New()
	h.Write(utf16le(password))
	return hmacMD5(h.Sum(nil), utf16le(strings.ToUpper(user)+domain))
}

func ntlmv2Response(key []byte, server, client [8]byte, stamp, info []byte) (response, session []byte) {
	temp := []byte{1, 1, 0, 0, 0, 0, 0, 0}
	temp = append(temp, stamp...)
	temp = append(temp, client[:]...)
	temp = append(temp, 0, 0, 0, 0)
	temp = append(temp, info...)
	temp = append(temp, 0, 0, 0, 0)
	proof := hmacMD5(key, server[:], temp)
	return append(append([]byte{}, proof...), temp...), hmacMD5(key, proof)
}

func hmacMD5(key []byte, parts ...[]byte) []byte {
	h := hmac.New(md5.New, key)
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func utf16le(s string) []byte {
	var out []byte
	for _, u := range utf16.Encode([]rune(s)) {
		out = binary.LittleEndian.AppendUint16(out, u)
	}
	return out
}

// filetime is 100ns intervals since 1601.
func filetime(t time.Time) []byte {
	return binary.LittleEndian.AppendUint64(nil, uint64(t.UnixNano()/100)+116444736000000000)
}

func newNonce() (n [8]byte) {
	_, _ = rand.Read(n[:])
	return n
}

// channelBinding is the MD5 of the GSS channel bindings structure over
// tls-server-end-point: the server certificate's hash, by the hash of the
// certificate's own signature, never weaker than SHA-256 (RFC 5929 4.1).
func channelBinding(cert *x509.Certificate) []byte {
	var sum []byte
	switch cert.SignatureAlgorithm {
	case x509.SHA384WithRSA, x509.SHA384WithRSAPSS, x509.ECDSAWithSHA384:
		s := sha512.Sum384(cert.Raw)
		sum = s[:]
	case x509.SHA512WithRSA, x509.SHA512WithRSAPSS, x509.ECDSAWithSHA512:
		s := sha512.Sum512(cert.Raw)
		sum = s[:]
	default:
		s := sha256.Sum256(cert.Raw)
		sum = s[:]
	}
	data := append([]byte("tls-server-end-point:"), sum...)
	b := make([]byte, 16) // no initiator and no acceptor address
	b = binary.LittleEndian.AppendUint32(b, uint32(len(data)))
	b = append(b, data...)
	out := md5.Sum(b)
	return out[:]
}
