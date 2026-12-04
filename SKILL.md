---
name: pqc-workstation-audit
description: Run a strictly read-only post-quantum cryptography (PQC) audit of a developer workstation across macOS, Linux, and Windows (SSH, TLS client stacks, VPNs, corporate proxies, SaaS endpoints, disk encryption, and local signing tools), classify harvest-now-decrypt-later vs live-auth risks, and output copy-pasteable remediation steps for the user. Use when asked to check PQC readiness, audit quantum-vulnerable SSH or TLS settings, or prepare a dev machine for post-quantum transition advisories such as NSA CNSA 2.0.
---

# Skill: PQC Workstation Audit

Audit a developer's workstation and day-to-day tooling for post-quantum cryptography (PQC) readiness, separate immediate confidentiality exposure from vendor-gated classical auth, and output exact remediation commands for the user to review and apply.

## Scope and safety rules

- **Workstation only.** Audit the developer's local machine, clients, network path, and day-to-day SaaS connections. Do not audit application codebases or production infrastructure they maintain unless asked separately.
- **Strictly read-only.** Never modify any system or user config file, generate or rotate keys, install packages, or alter services. Present findings and copy-pasteable remediation steps so the user decides what to run.
- **Never read credential-bearing files.** Never open private SSH or GPG keys, WireGuard `.conf` files, raw `~/.kube/config` files, API tokens, passwords, `.env` values, or browser cookie databases. Inspect only public keys, non-secret metadata commands, software versions, and negotiated algorithms.
- **Never weaken transport verification.** Never disable SSH host-key verification or TLS certificate verification when running probes.
- **Never disrupt running apps.** Do not restart, quit, or lock profiles of running browsers or desktop apps.
- **Adapt to the host OS.** Detect the OS first (macOS, Linux, or Windows / WSL) and run only commands native to that environment.

## Risk model

Classify every finding into one of four categories so the user focuses on real exposure first:

1. **Immediate (HNDL: harvest-now, decrypt-later):** Classical public-key key exchange in transit (SSH KEX, TLS 1.2/1.3, VPN tunnels) or asymmetrically encrypted files and email at rest (PGP, S/MIME, classical X25519 or RSA `age`/`sops` files). Highest urgency today.
2. **Long-lived signatures:** OS and firmware updates, Git commit and tag signing, package and release signing. Medium-to-high urgency because roots of trust rotate slowly.
3. **Live auth only:** SSH login keys, TLS server and client certificates, SSO/OAuth/JWT/SAML, FIDO2 passkeys. Requires an active quantum computer at connection time, not vulnerable to HNDL. Track and keep clients updated.
4. **Symmetric (mostly unaffected):** Full-disk encryption (AES-256), ChaCha20-Poly1305, HMAC-SHA256, TOTP, and random high-entropy API keys. Grover's algorithm halves brute-force strength (256-bit retains 128-bit PQ security). Risk sits in how long-lived tokens are transmitted or stored.

## Procedure

Run the five checks below in read-only mode (parallelize independent commands).

### 1. SSH client, OS overrides, keys, and live Git handshakes

- Check the active `ssh` binary path and version (`ssh -V`). On Windows, check whether `ssh` resolves to OpenSSH for Windows (`C:\Windows\System32\OpenSSH\ssh.exe`) or Git Bash's bundled OpenSSH.
- Check effective `KexAlgorithms` (`ssh -G github.com` and any other Git hosts configured in `~/.ssh/config`).
- Check OS-level SSH crypto overrides that silently prepend classical KEX ahead of OpenSSH's default `mlkem768x25519-sha256`:
  - **macOS:** `/etc/ssh/ssh_config`, `/etc/ssh/ssh_config.d/*`, and `/etc/ssh/crypto.conf` (Apple's default often sets `KexAlgorithms ^ecdh-sha2-nistp256`).
  - **Linux:** `/etc/ssh/ssh_config`, `/etc/ssh/ssh_config.d/*`, and distro crypto policies (for example `/etc/crypto-policies/back-ends/openssh.config` on RHEL/Fedora).
  - **Windows:** `%ProgramData%\ssh\ssh_config` and Git Bash's `/etc/ssh/ssh_config`.
- Inspect public keys only (`ssh-keygen -l -f` on each `*.pub` file in `~/.ssh/` or `%USERPROFILE%\.ssh\`). Flag DSA keys, RSA keys under 3072 bits, or clients still negotiating SHA-1 `ssh-rsa`.
- Probe live SSH handshakes against `github.com` and any other configured Git hosts while keeping strict host-key verification enabled:
  - `ssh -vv -T -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes -o PreferredAuthentications=none git@<host>`
  - Always keep `StrictHostKeyChecking=yes` and the default `known_hosts` file. OpenSSH enforces host-key verification, never modifies `known_hosts`, and still prints both the server's `KEX algorithms` proposal and the negotiated `kex: algorithm:` line even if a host is not yet trusted.

### 2. OS, full-disk encryption, VPNs, and TLS-inspection proxies

- **OS and disk encryption:**
  - **macOS:** `sw_vers` and `fdesetup status` (FileVault).
  - **Linux:** `/etc/os-release` and `lsblk -f` or `dmsetup status` (LUKS / dm-crypt).
  - **Windows:** `Get-ComputerInfo` (or `winver`) and `manage-bde -status` or `Get-BitLockerVolume` (BitLocker).
- **VPNs and tunnel protocols:**
  - Check active tunnel interfaces (`ifconfig`/`scutil --nc list` on macOS, `ip link`/`nmcli` on Linux, `Get-VpnConnection` on Windows) and installed VPN clients (Cloudflare WARP, Tailscale, WireGuard, OpenVPN, IPsec/IKEv2, GlobalProtect, AnyConnect).
  - If `warp-cli` is installed, run `warp-cli status` and `warp-cli settings`. Specifically check whether the tunnel protocol is set to `WireGuard` (classical Curve25519) even when `Post-quantum support for MASQUE` is enabled.
  - If WireGuard is present, do not open WireGuard `.conf` files or run key-dumping commands. Report that standard WireGuard uses classical Curve25519 key exchange, and ask the user whether their tunnels use an additional pre-shared key or a post-quantum wrapper (such as Rosenpass).
- **Proxies and enterprise trust stores (MITM detection):**
  - Check system proxy config (`scutil --proxy` on macOS, `HTTP_PROXY`/`HTTPS_PROXY` env vars on Linux, `netsh winhttp show proxy` on Windows).
  - List custom/admin root CAs (`security dump-trust-settings -d` on macOS, `/usr/local/share/ca-certificates` or `/etc/pki/ca-trust` on Linux, `Get-ChildItem Cert:\LocalMachine\Root` filtered for non-default CAs on Windows) to spot TLS-inspecting gateways (Zscaler, Netskope, Cloudflare Gateway, corporate proxies).

### 3. Local TLS client stacks

Every runtime and CLI ships or links its own TLS library. Test each installed tool against `https://cloudflare.com/cdn-cgi/trace` and check `tls=` and `kex=` (looking for `TLSv1.3` and `X25519MLKEM768`):

- System `curl` (and Homebrew/Linuxbrew/Scoop/Chocolatey `curl` if separate).
- `git` (`git --version`, `git config --show-origin http.sslBackend`, and linked TLS/libcurl backend).
- `python3` / `python` (`ssl.OPENSSL_VERSION` and `urllib.request`).
- `node` (`process.version`, `process.versions.openssl`, and `fetch`).
- `go` and Go-compiled CLIs (`go version` and `go version -m` on `gh`, `glab`, `docker`, `kubectl`, `terraform`, `colima`, `tailscale`; Go 1.24+ enables `X25519MLKEM768` by default).
- `openssl` (system and package-manager versions; OpenSSL 3.5+ supports ML-KEM).
- Cloud and package CLIs (`aws`, `gcloud`, `az`, `uv`, `npm`, `cargo`, `brew`, `winget`) versions and underlying runtimes.

### 4. Day-to-day SaaS HTTPS endpoints

Using an ML-KEM-capable TLS client (such as OpenSSL 3.5+/4.x `s_client`, or a short Go 1.24+ / Python-OpenSSL-3.5+ probe), inspect the **negotiated TLS 1.3 key exchange group** (`X25519MLKEM768` vs classical `X25519`/`secp256r1`/`secp384r1`/`secp521r1`) and **certificate issuer** on the user's real SaaS hosts:

- Source control: `github.com`, `api.github.com`, and any configured GitLab or Bitbucket hosts.
- Mail, chat, and project tools: `outlook.office.com`, `teams.microsoft.com`, `slack.com`, `atlassian.net`, or equivalent hosts the user relies on.
- AI coding / LLM APIs: `api.openai.com`, `api.anthropic.com`, or other endpoints in use.

Pay attention to two subtleties:
- **Split inspection:** If a corporate TLS gateway intercepts some hosts (showing a gateway CA issuer) and bypasses others (showing DigiCert/Sectigo/Microsoft/Let's Encrypt), report both. PQ KEX on an intercepted host protects the client-to-gateway leg; gateway-to-origin depends on the origin.
- **Git SSH vs HTTPS:** If a Git host's HTTPS endpoint negotiates classical `X25519` while its SSH endpoint supports `mlkem768x25519-sha256`, highlight that Git over PQ SSH is stronger than HTTPS today.

### 5. Keys, signing, local secret stores, and desktop apps

- **Git signing:** `git config --list --show-origin` filtered for `sign`, `gpg`, `ssh`, `ssl`, `proxy` (do not print credentials or helper tokens).
- **GPG:** `gpg --version` and `gpg --list-keys --keyid-format short` (algorithms and usage flags only). Call out whether any encryption subkey (`[E]`) exists (HNDL risk if used for encrypted files or email) vs signing-only (`[SC]`).
- **Local asymmetric vaults and kubeconfig:** Check only whether `age`, `sops`, `pass`, or `kubectl` are installed (`command -v` / `Get-Command`). Do not read `~/.kube/config` directly; if `kubectl` is present and the user wants Kubernetes auth checked, inspect only the redacted view via `kubectl config view --minify` (which omits secret data by default).
- **Browsers, Electron apps, and DB clients:** Check installed versions of browsers (Chrome, Edge, Firefox, Safari, Brave, Arc), Electron/desktop apps (VS Code, Cursor, Slack, Teams, Outlook, Zoom, Postman), and DB clients (DBeaver, TablePlus, DataGrip, `psql`). Note that Electron apps bundle their own Chromium/OpenSSL and JDBC/DB drivers often default to classical TLS.

## Output format

Present a concise report organized into:

1. **Fixable locally right now** (ordered by HNDL impact, with exact copy-pasteable config snippets and verification commands for the user to run).
2. **IT / network policy gaps to escalate** (such as VPN protocol upgrades or TLS-inspection proxy downgrades).
3. **Vendor-controlled or classical-only items to track** (SaaS endpoints still on classical KEX, SSH auth/host keys awaiting ML-DSA, commit signing PQC, and CNSA 2.0 gaps such as ML-KEM-768 vs ML-KEM-1024 if NSS compliance applies).
4. **Already in good shape** (brief inventory of verified PQ-ready stacks and symmetric controls).

## Remediation guidance to include in the report

Do not execute these changes automatically. Include the relevant snippets and verification steps in the report for the user to review and run:

- **SSH KEX override (`~/.ssh/config` or `%USERPROFILE%\.ssh\config`):**
  - Because user SSH config is evaluated before system config (first value wins), suggest strict PQ-only on hosts confirmed to support it (for example `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512` under `Host github.com`).
  - Under `Host *`, suggest PQ-preferred with fallback (`KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512`) so older servers and local VMs (such as Colima, Lima, WSL, or legacy bastions) keep working.
  - Provide the verification commands (`ssh -G <host>` and the `StrictHostKeyChecking=yes` handshake probe) so the user can confirm `mlkem768x25519-sha256` or `sntrup761x25519-sha512` is negotiated after editing.
- **Weak SSH keys:** If RSA keys under 3072 bits or DSA keys exist, recommend generating `ssh-ed25519` (or `ecdsa-sha2-nistp384` / RSA >= 3072 bits if strict CNSA 1.0 fallback is required) and rotating them on the remote host before retiring the old key.
- **Outdated runtimes:** Note which packages need upgrading for PQ support: OpenSSH (9.9+ for ML-KEM), OpenSSL (3.5+), Go (1.24+), Node, Python, or `curl`.

## Common mistakes

- Weakening or bypassing SSH host-key verification when probing KEX (always keep `StrictHostKeyChecking=yes`).
- Opening WireGuard `.conf` files, raw `~/.kube/config`, or private keys during a read-only audit.
- Treating classical SSH login keys as an HNDL emergency while overlooking classical SSH KEX or WireGuard VPN tunnels.
- Assuming modern OpenSSH negotiates PQ KEX without testing live (missing OS overrides like macOS `/etc/ssh/crypto.conf` or Linux crypto-policies).
- Assuming browser PQ TLS means `curl`, `git`, `python`, `node`, or cloud CLIs also negotiate PQ TLS.
- Probing only `cloudflare.com/cdn-cgi/trace` behind a Cloudflare Gateway proxy and assuming direct-bypassed SaaS hosts also use PQ TLS.
- Suggesting strict PQ-only `KexAlgorithms` under `Host *`, which breaks local VMs or legacy SSH servers.
