package traffic

// HTTP message model — the structured, lossless layer of the replay engine. A
// request is parsed into an ordered, case- and duplicate-preserving structure
// and serialized back to bytes: the request line, header order/case/duplicates
// and body bytes survive a parse->serialize round-trip, with canonical CRLF on
// output. The point is to represent hostile/odd requests exactly, not to
// validate them. Content-Length is never recomputed here — the send path owns
// that. No network, no dependencies — pure and unit-testable.
//
// Ported from CyberStrike (AGPL-3.0-only, Copyright (C) 2026 Cyberstrike,
// https://cyberstrike.io/), itself a fork of OpenCode (https://opencode.ai).
// CyberStrike source: packages/cyberstrike/src/replay/{message,response}.ts.
// Modified by the Hermite project, 2026-12-19: ported to Go. Part of Hermite,
// licensed under AGPL-3.0-only. See LICENSE and NOTICE.

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	crByte = 0x0d
	lfByte = 0x0a
)

// RawRequest is a parsed HTTP request. Target is the request-target exactly as
// it appears on the request line (origin-form path?query, or absolute/authority
// form) — NOT normalized, so "..", "%2e", "//" survive.
type RawRequest struct {
	Method  string
	Target  string
	Version string // e.g. "HTTP/1.1"
	Headers []ReplayHeader
	Body    []byte
}

// RawResponse is a parsed HTTP response (status line + headers + body bytes).
// Header order, case and duplicates are preserved; the body is verbatim (no
// de-chunking — that is a transport concern).
type RawResponse struct {
	Version string
	Status  int
	Reason  string
	Headers []ReplayHeader
	Body    []byte
}

// findHeaderEnd returns the offset of the first body byte after the blank line
// that ends the header block, tolerating CRLFCRLF and bare LFLF, or -1.
func findHeaderEnd(b []byte) int {
	for i := 0; i+1 < len(b); i++ {
		if b[i] == crByte && b[i+1] == lfByte && i+3 < len(b) && b[i+2] == crByte && b[i+3] == lfByte {
			return i + 4
		}
		if b[i] == lfByte && b[i+1] == lfByte {
			return i + 2
		}
	}
	return -1
}

// headerLinesOf splits a header block into physical lines, tolerating CRLF or
// bare LF and dropping a trailing CR, then drops trailing empty lines.
func headerLinesOf(block string) []string {
	lines := strings.Split(block, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSuffix(l, "\r")
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// parseHeaderLine splits one "Name: value" line, stripping a single optional
// leading space after the colon. A line with no colon becomes {name, ""} so a
// round-trip does not drop it.
func parseHeaderLine(line string) ReplayHeader {
	colon := strings.IndexByte(line, ':')
	if colon == -1 {
		return ReplayHeader{Name: line}
	}
	name := line[:colon]
	value := line[colon+1:]
	value = strings.TrimPrefix(value, " ")
	return ReplayHeader{Name: name, Value: value}
}

// ParseRawRequest parses raw request bytes into a RawRequest. It errors only on
// a missing/blank or malformed request line; everything else is accepted as-is.
func ParseRawRequest(input []byte) (RawRequest, error) {
	headerEnd := findHeaderEnd(input)
	var headerBytes, body []byte
	if headerEnd == -1 {
		headerBytes = input
	} else {
		headerBytes = input[:headerEnd]
		body = input[headerEnd:]
	}
	lines := headerLinesOf(string(headerBytes))
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return RawRequest{}, fmt.Errorf("parse request: empty or missing request line")
	}
	requestLine := lines[0]
	lines = lines[1:]

	// METHOD SP request-target SP HTTP-version: split on the FIRST and LAST
	// single space so a target containing spaces survives intact.
	firstSpace := strings.IndexByte(requestLine, ' ')
	lastSpace := strings.LastIndexByte(requestLine, ' ')
	if firstSpace == -1 || firstSpace == lastSpace {
		return RawRequest{}, fmt.Errorf("parse request: malformed request line: %q", requestLine)
	}
	req := RawRequest{
		Method:  requestLine[:firstSpace],
		Target:  requestLine[firstSpace+1 : lastSpace],
		Version: requestLine[lastSpace+1:],
		Body:    body,
	}
	for _, line := range lines {
		if line == "" {
			continue
		}
		req.Headers = append(req.Headers, parseHeaderLine(line))
	}
	return req, nil
}

// Bytes serializes a RawRequest with canonical CRLF line endings. Content-Length
// is not touched (the send path owns it), so a deliberate mismatch stays possible.
func (r RawRequest) Bytes() []byte {
	var head strings.Builder
	fmt.Fprintf(&head, "%s %s %s\r\n", r.Method, r.Target, r.Version)
	for i, h := range r.Headers {
		if i > 0 {
			head.WriteString("\r\n")
		}
		head.WriteString(h.Name)
		head.WriteString(": ")
		head.WriteString(h.Value)
	}
	if len(r.Headers) > 0 {
		head.WriteString("\r\n\r\n")
	} else {
		head.WriteString("\r\n")
	}
	out := make([]byte, 0, head.Len()+len(r.Body))
	out = append(out, head.String()...)
	out = append(out, r.Body...)
	return out
}

// ParseRawResponse parses raw response bytes into a RawResponse.
func ParseRawResponse(input []byte) (RawResponse, error) {
	headerEnd := findHeaderEnd(input)
	var headerBytes, body []byte
	if headerEnd == -1 {
		headerBytes = input
	} else {
		headerBytes = input[:headerEnd]
		body = input[headerEnd:]
	}
	lines := headerLinesOf(string(headerBytes))
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return RawResponse{}, fmt.Errorf("parse response: empty or missing status line")
	}
	statusLine := lines[0]
	lines = lines[1:]

	// HTTP-version SP status-code SP reason-phrase; split on the first two spaces.
	firstSpace := strings.IndexByte(statusLine, ' ')
	if firstSpace == -1 {
		return RawResponse{}, fmt.Errorf("parse response: malformed status line: %q", statusLine)
	}
	version := statusLine[:firstSpace]
	afterVersion := statusLine[firstSpace+1:]
	secondSpace := strings.IndexByte(afterVersion, ' ')
	statusStr := afterVersion
	reason := ""
	if secondSpace != -1 {
		statusStr = afterVersion[:secondSpace]
		reason = afterVersion[secondSpace+1:]
	}
	status, err := strconv.Atoi(statusStr)
	if err != nil {
		return RawResponse{}, fmt.Errorf("parse response: non-numeric status: %q", statusStr)
	}
	res := RawResponse{Version: version, Status: status, Reason: reason, Body: body}
	for _, line := range lines {
		if line == "" {
			continue
		}
		res.Headers = append(res.Headers, parseHeaderLine(line))
	}
	return res, nil
}

// Header returns the first header value matching name (case-insensitive).
func (r RawResponse) Header(name string) (string, bool) {
	lower := strings.ToLower(name)
	for _, h := range r.Headers {
		if strings.ToLower(h.Name) == lower {
			return h.Value, true
		}
	}
	return "", false
}

// HasRetryAfter reports whether a Retry-After header is present.
func (r RawResponse) HasRetryAfter() bool {
	_, ok := r.Header("Retry-After")
	return ok
}
