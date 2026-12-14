# Security Model — Antigravity Bridge

## Threat Model

Because Antigravity 2 has local access to files and shell commands on the host workstation, unauthorized access to the bridge equals unauthorized access to the host. All controls follow defense-in-depth:

1. **Network Isolation (Layer 1 — Recommended)**:
   - Backend binds exclusively to `127.0.0.1`.
   - Exposed exclusively inside the owner's WireGuard tailnet via `tailscale serve` (valid HTTPS, invisible to the public internet).
2. **Zero Secrets in Public Repository (Layer 2)**:
   - `docs/` contains only static UI assets.
   - Credentials, TOTP secrets, and hashed recovery codes live strictly in `~/.config/antigravity-bridge/auth.json` (`0600`, inside `0700` directory).
   - Startup refuses to load `auth.json` if POSIX permissions allow group or world access.
3. **Strong Two-Factor Authentication (Layer 3)**:
   - Passwords hashed with Node native `scrypt` (`N=65536, r=8, p=1`, 32-byte salt, 64-byte key).
   - Constant-time username & hash comparison with dummy `scrypt` verification on unknown username to resist timing enumeration.
   - Stage 1 issues only a short-lived (120s), single-use, client-fingerprint-bound `challengeToken` (max 3 attempts) — never API access.
   - Stage 2 requires valid RFC 6238 TOTP (Google Authenticator) with persistent anti-replay (`step > lastUsedTotpStep`) or a single-use scrypt-hashed recovery code.
   - Sessions use 256-bit random opaque tokens stored only as SHA-256 hashes server-side, bound to User-Agent hash, with 30-minute sliding idle expiry, 8-hour hard expiry, and instant revocation (`/api/auth/logout`, `/api/auth/logout-all`).
4. **Brute-Force, Injection & XSS Mitigations (Layer 4)**:
   - Per-IP and global sliding-window rate limits with exponential lockout on `/api/auth/*`.
   - Strict CORS allowlist (never `*`) and strict `application/json` + payload size caps.
   - Zero `innerHTML` / `eval`, strict CSP, and URL protocol filtering (`http:` / `https:` only) in Markdown rendering.
   - Strict UUID validation + `path.resolve` boundary check before reading `transcript.jsonl`.
   - `child_process.execFile(..., { shell: false })` with `--` argument termination for `agentapi`.
   - Zero runtime npm dependencies.
