# Third-Party Notices

Hermite (AGPL-3.0-only) incorporates code from the upstream projects below. This
file collects their license texts and notices. See `NOTICE` for the provenance
summary and the per-file change-notice convention, and `docs/LICENSE_SCAN.md`
for the dependency license scan.

---

## 1. CyberStrike — AGPL-3.0-only

- Copyright (C) 2026 Cyberstrike — https://cyberstrike.io/
- Source: https://github.com/CyberStrikeus/CyberStrike

CyberStrike is licensed under the GNU Affero General Public License, version 3
only. Because Hermite is itself distributed under AGPL-3.0-only, the full text
of that license is the project's `LICENSE` file and is not duplicated here.

Ported CyberStrike capabilities currently include: the traffic signal/rule
engine and taxonomy, HTTPQL, the reflection/template canary engine, inject-point
enumeration and inject-probe detection, the replay/tamper engine and encoding
toolkit, the replay-safety guard, the verification-token gate and VRT taxonomy,
cross-exchange correlation, and the agent tools that expose them. Each ported
file carries a per-file change notice.

---

## 2. OpenCode — MIT License

CyberStrike is a fork of OpenCode; code reaching Hermite through CyberStrike
that originates in OpenCode is, in that upstream, under the MIT License.

- Project: OpenCode — https://opencode.ai/ — https://github.com/sst/opencode

The MIT License text (the exact upstream copyright line — holder and year — is
taken from the OpenCode repository when Hermite ports OpenCode-derived code;
reproduced here as the standard MIT terms):

```
MIT License

Copyright (c) the OpenCode authors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

> Note: MIT is compatible with AGPL-3.0; OpenCode-derived code may be
> incorporated into this AGPL-3.0 work as long as OpenCode's MIT notice is
> preserved (see the per-file convention in `NOTICE`).

---

## 3. ARTEX

Hermite began as a fork/rebrand of ARTEX; the bulk of the backend and web app
derives from it.
