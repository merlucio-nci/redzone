# Security Policy

## Authorized testing only

REDZONE is intended for authorized security testing, research and defensive engineering. Use it only on systems, source trees and binaries you own or have explicit written permission to test. You are responsible for complying with the law, program rules and the target owner's scope.

## Non-weaponization policy

REDZONE produces analysis and evidence artifacts. It never emits shellcode, ROP/JOP chains, mitigation bypasses, weaponized exploit payloads or instructions for unauthorized access. Autopsy output is explicitly evidence-only:

- The LAB-ONLY redzone unpoison experiment is marked **NOT DISCLOSABLE**.
- Benchmark canaries (`magma_log`, `__magma_*`) block advisory disclosure.
- Affected versions, CVSS scores and attacker reachability are recorded as unknown unless the operator supplies evidence.

## Built-in self-security controls

| Area | Control |
| --- | --- |
| Git acquisition | URL allowlist (`https`, `http`, `ssh`, `git`, SCP-style `user@host:path`), leading-dash rejection, `--` before URL, `GIT_ALLOW_PROTOCOL`, `core.hooksPath=/dev/null`. |
| Git diff | Ranges reject leading `-` and control characters; `git diff ... --` terminates revisions. |
| Local dashboard | CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control: no-store`; loopback `Host` validation blocks DNS rebinding. |
| LLM endpoint | Loopback-only by default, resolved-IP loopback verification on every `SocketAddr`, CRLF/control rejection, explicit `--allow-remote` for HTTP LAN endpoints with an optional Bearer key. |
| Agentic harness loop | Pre-compile static safety gate rejects `main()`, process execution (`system`, `popen`, `exec*`, `posix_spawn*`, `syscall`), sockets, filesystem mutation (`fopen`, `open`, `rename`, `unlink`, `remove`, `chmod`, `chown`, `mkdir`, `symlink`), dynamic loading (`dlopen`, `dlsym`), inline assembly, token pasting (`##`) and comment/line-continuation obfuscation before compiling or running LLM-proposed C. |
| GDB lab | Breakpoint file paths containing CR, LF, NUL, semicolons, quotes, backticks, whitespace or control characters are rejected. |
| SVG output | All dynamic influence/heap strings are XML-escaped. |
| Build flags | `--no-sanitize` values must match `^[a-z0-9_-]+$`; harness `--cleanup` must be a C identifier; `--jmpbuf` accepts only a C identifier or member chain (`redzone_ctx->jmpbuf`, `ctx.jmp`, `jb`) with letters, digits, underscores, `->` and `.` (no calls, commas, operators or control characters). |
| Container | Runtime runs as unprivileged `uid=10001(redzone)`, with `WORKDIR /work`; the non-root container is the real execution boundary for LLM-proposed code because the static C gate is a lexical filter over an advanced language and cannot prove absence of every evasion. |

## Data handling

- The local dashboard binds to loopback by default and serves one immutable `Snapshot`. It has no authentication; do not expose it to an untrusted network.
- LLM prompts may include target signatures, type snippets, test examples and failing harness sources. Review the target's sensitivity before enabling a remote LLM endpoint.
- Disclosure bundles are written locally. REDZONE does not upload them.

## Responsible disclosure

1. Validate the finding against a fixed build or control target when possible.
2. Keep the raw report, minimized input, stack hash and environment details.
3. State affected versions and reachability as unknown unless proven.
4. Contact the affected project through its published security channel; do not open a public issue with a weaponized payload.
5. If a benchmark canary is detected, do not disclose the finding; it belongs to a synthetic evaluation.

## Reporting a REDZONE security issue

Report vulnerabilities in REDZONE itself privately to the maintainers. Include the version or commit, a minimal reproduction and the affected invariant or control. Do not include third-party target data you are not authorized to share.
