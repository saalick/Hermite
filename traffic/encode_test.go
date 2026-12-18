package traffic

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"testing"
)

func b64Decode(s string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	return string(b), err
}

func hexDecode(s string) (string, error) {
	b, err := hex.DecodeString(s)
	return string(b), err
}

// percentDecode reverses encodeURIComponent-style output. url.QueryUnescape maps
// '+' to space, but our url codec never emits '+' (space -> %20), so it round-trips.
func percentDecode(s string) (string, error) {
	return url.QueryUnescape(s)
}

// Known vectors per codec, plus the pipeline composition law.
func TestEncodeKnownVectors(t *testing.T) {
	cases := []struct {
		codec Codec
		in    string
		want  string
	}{
		{CodecURL, "a b&c=d", "a%20b%26c%3Dd"},
		{CodecURL, "safe-._~", "safe-._~"},
		{CodecURLAll, "AB", "%41%42"},
		{CodecURLDouble, "a b", "a%2520b"},
		{CodecBase64, "hello", "aGVsbG8="},
		{CodecBase64, "\xfb\xff", "+/8="},
		{CodecBase64URL, "\xfb\xff", "-_8"},
		{CodecHex, "AB", "4142"},
		{CodecOverlongUTF8, ".", "\xc0\xae"},
		{CodecOverlongUTF8, "/", "\xc0\xaf"},
		{CodecHTMLDec, "<>", "&#60;&#62;"},
		{CodecHTMLHex, "<>", "&#x3c;&#x3e;"},
		{CodecUnicode, "A€", "\\u0041\\u20ac"},
		{CodecUnicode, "\U0001F600", "\\ud83d\\ude00"}, // surrogate pair preserved
		{CodecUpper, "aB", "AB"},
		{CodecLower, "aB", "ab"},
	}
	for _, c := range cases {
		got, ok := EncodeApply(c.in, c.codec)
		if !ok {
			t.Errorf("%s(%q): ok=false", c.codec, c.in)
		}
		if got != c.want {
			t.Errorf("%s(%q) = %q, want %q", c.codec, c.in, got, c.want)
		}
	}
}

func TestEncodeUnknownCodec(t *testing.T) {
	got, ok := EncodeApply("x", Codec("nope"))
	if ok || got != "x" {
		t.Fatalf("unknown codec: got (%q, %v), want (%q, false)", got, ok, "x")
	}
}

// Round-trip: a reversible codec decodes back to the input for a range of bytes.
func TestEncodeRoundTrip(t *testing.T) {
	inputs := []string{"", "hello world", "a b&c=d", "<script>", "你好", "\x00\x01\xff", "\U0001F600 café"}
	for _, in := range inputs {
		// base64
		if enc, _ := EncodeApply(in, CodecBase64); true {
			if dec, err := b64Decode(enc); err != nil || dec != in {
				t.Errorf("base64 round-trip %q: got %q err %v", in, dec, err)
			}
		}
		// hex
		if enc, _ := EncodeApply(in, CodecHex); true {
			if dec, err := hexDecode(enc); err != nil || dec != in {
				t.Errorf("hex round-trip %q: got %q err %v", in, dec, err)
			}
		}
		// url (decode with net/url semantics approximated by percent-decode)
		if enc, _ := EncodeApply(in, CodecURL); true {
			if dec, err := percentDecode(enc); err != nil || dec != in {
				t.Errorf("url round-trip %q: got %q err %v", in, dec, err)
			}
		}
	}
}

// The pipeline composes left to right: pipeline(x,[base64,url]) == url(base64(x)).
func TestEncodePipelineComposition(t *testing.T) {
	x := "a b"
	b64, _ := EncodeApply(x, CodecBase64) // "YSBi"
	want, _ := EncodeApply(b64, CodecURL)
	got, ok := EncodePipeline(x, []Codec{CodecBase64, CodecURL})
	if !ok || got != want {
		t.Fatalf("pipeline = %q (ok %v), want %q", got, ok, want)
	}
	if b64 != "YSBi" {
		t.Fatalf("base64(%q) = %q, want YSBi", x, b64)
	}
}

func TestEncodePipelineUnknownIsNotOK(t *testing.T) {
	got, ok := EncodePipeline("x", []Codec{CodecUpper, Codec("bad")})
	if ok {
		t.Fatal("pipeline with unknown codec should report ok=false")
	}
	if got != "X" { // the good step still applied
		t.Fatalf("got %q, want X", got)
	}
}
