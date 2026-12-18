package traffic

// Encoding toolkit — deterministic, composable codecs the agent applies to a
// payload before it lands on the wire. WAF-bypass testing needs exact control
// over encoding (single vs double URL-encode, overlong forms, HTML entities,
// case), so encoding is an EXPLICIT step separate from mutation: tamper.go keeps
// values raw, Encode transforms them on request. Byte-oriented codecs (url-all,
// hex, base64) operate on UTF-8 bytes so multi-byte input is handled correctly;
// text-oriented codecs (html/unicode/case) operate on characters. Codecs chain
// via EncodePipeline. No network, no dependencies.
//
// Ported from CyberStrike (AGPL-3.0-only, Copyright (C) 2026 Cyberstrike,
// https://cyberstrike.io/), itself a fork of OpenCode (https://opencode.ai).
// CyberStrike source: packages/cyberstrike/src/replay/encode.ts.
// Modified by the Hermite project, 2026-12-19: ported to Go. Part of Hermite,
// licensed under AGPL-3.0-only. See LICENSE and NOTICE.

import (
	"encoding/base64"
	"fmt"
	"strings"
	"unicode/utf16"
)

// Codec names one deterministic encoding step.
type Codec string

const (
	CodecURL          Codec = "url"        // encodeURIComponent — standard percent-encoding
	CodecURLAll       Codec = "url-all"    // percent-encode EVERY byte (aggressive WAF bypass)
	CodecURLDouble    Codec = "url-double" // apply url twice
	CodecBase64       Codec = "base64"
	CodecBase64URL    Codec = "base64url"     // base64url, no padding
	CodecHex          Codec = "hex"           // lowercase hex of UTF-8 bytes, no separator
	CodecOverlongUTF8 Codec = "overlong-utf8" // each ASCII byte as a 2-byte overlong UTF-8 form (WAF bypass)
	CodecHTMLDec      Codec = "html-dec"      // each char -> &#NN;
	CodecHTMLHex      Codec = "html-hex"      // each char -> &#xHH;
	CodecUnicode      Codec = "unicode"       // each UTF-16 code unit -> \uXXXX
	CodecUpper        Codec = "upper"
	CodecLower        Codec = "lower"
)

// uriComponentUnreserved are the characters encodeURIComponent leaves untouched.
func uriComponentUnreserved(b byte) bool {
	switch {
	case b >= 'A' && b <= 'Z', b >= 'a' && b <= 'z', b >= '0' && b <= '9':
		return true
	}
	switch b {
	case '-', '_', '.', '!', '~', '*', '\'', '(', ')':
		return true
	}
	return false
}

// encodeURIComponentLike percent-encodes like JS encodeURIComponent: UTF-8 bytes,
// uppercase hex, unreserved set preserved, space -> %20 (not '+').
func encodeURIComponentLike(s string) string {
	var out strings.Builder
	for _, b := range []byte(s) {
		if uriComponentUnreserved(b) {
			out.WriteByte(b)
			continue
		}
		fmt.Fprintf(&out, "%%%02X", b)
	}
	return out.String()
}

func percentAll(s string) string {
	var out strings.Builder
	for _, b := range []byte(s) {
		fmt.Fprintf(&out, "%%%02X", b)
	}
	return out.String()
}

func hexAll(s string) string {
	var out strings.Builder
	for _, b := range []byte(s) {
		fmt.Fprintf(&out, "%02x", b)
	}
	return out.String()
}

// overlongUTF8 re-encodes each ASCII byte (0x00–0x7F) as its 2-byte overlong
// UTF-8 form: 110xxxxx 10xxxxxx. These sequences are invalid UTF-8 (a strict
// decoder rejects them) but some lenient parsers decode them back to the ASCII
// character, so "." becomes 0xC0 0xAE — a classic traversal/filter bypass. A
// non-ASCII byte is passed through unchanged.
func overlongUTF8(s string) string {
	var out strings.Builder
	for _, b := range []byte(s) {
		if b < 0x80 {
			out.WriteByte(0xC0 | (b >> 6))
			out.WriteByte(0x80 | (b & 0x3F))
		} else {
			out.WriteByte(b)
		}
	}
	return out.String()
}

func htmlDec(s string) string {
	var out strings.Builder
	for _, r := range s {
		fmt.Fprintf(&out, "&#%d;", r)
	}
	return out.String()
}

func htmlHex(s string) string {
	var out strings.Builder
	for _, r := range s {
		fmt.Fprintf(&out, "&#x%x;", r)
	}
	return out.String()
}

// unicodeEscape emits one \uXXXX per UTF-16 code unit, so an astral char becomes
// a surrogate pair — what a JS/JSON string literal actually contains.
func unicodeEscape(s string) string {
	var out strings.Builder
	for _, u := range utf16.Encode([]rune(s)) {
		fmt.Fprintf(&out, "\\u%04x", u)
	}
	return out.String()
}

// EncodeApply applies a single codec. An unknown codec returns the input
// unchanged with ok=false, so a caller can report a bad codec name.
func EncodeApply(input string, codec Codec) (string, bool) {
	switch codec {
	case CodecURL:
		return encodeURIComponentLike(input), true
	case CodecURLAll:
		return percentAll(input), true
	case CodecURLDouble:
		return encodeURIComponentLike(encodeURIComponentLike(input)), true
	case CodecBase64:
		return base64.StdEncoding.EncodeToString([]byte(input)), true
	case CodecBase64URL:
		return base64.RawURLEncoding.EncodeToString([]byte(input)), true
	case CodecHex:
		return hexAll(input), true
	case CodecOverlongUTF8:
		return overlongUTF8(input), true
	case CodecHTMLDec:
		return htmlDec(input), true
	case CodecHTMLHex:
		return htmlHex(input), true
	case CodecUnicode:
		return unicodeEscape(input), true
	case CodecUpper:
		return strings.ToUpper(input), true
	case CodecLower:
		return strings.ToLower(input), true
	}
	return input, false
}

// EncodePipeline applies codecs left to right:
// EncodePipeline(x, ["base64","url"]) == url(base64(x)). An unknown codec is a
// no-op in the chain and makes ok=false.
func EncodePipeline(input string, codecs []Codec) (string, bool) {
	ok := true
	acc := input
	for _, c := range codecs {
		var applied bool
		acc, applied = EncodeApply(acc, c)
		if !applied {
			ok = false
		}
	}
	return acc, ok
}
