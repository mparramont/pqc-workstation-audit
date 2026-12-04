# pqc-workstation-audit

An OS-agnostic agent skill that runs a read-only post-quantum cryptography (PQC) audit of a developer workstation across macOS, Linux, and Windows.

It focuses on the tools and network paths a developer uses day to day (not the apps or infrastructure they maintain), separates immediate harvest-now-decrypt-later (HNDL) confidentiality risks from live-auth and vendor-gated items, and outputs copy-pasteable remediation steps for the user to review and apply.

## What it checks

- **SSH:** OpenSSH version, OS-level crypto overrides (such as macOS `/etc/ssh/crypto.conf`, Linux crypto-policies, or Windows `%ProgramData%\ssh\ssh_config`), public key types and sizes, and live negotiated KEX against Git hosts (with strict host-key checking enabled).
- **Workstation and network:** OS version, full-disk encryption (FileVault, LUKS, BitLocker), VPN tunnel protocols (such as WireGuard vs PQ MASQUE/IKEv2), and corporate TLS-inspection proxies.
- **Local TLS client stacks:** Whether `curl`, `git`, `python`, `node`, `go`, Go-built CLIs (`gh`, `glab`, `docker`, `kubectl`), and `openssl` negotiate `TLSv1.3` with `X25519MLKEM768`.
- **Day-to-day SaaS endpoints:** Live TLS 1.3 key exchange group and certificate issuer on Git, mail, chat, issue-tracker, and AI API hosts.
- **Keys, signing, and local tools:** Git commit signing, GPG public keys and encryption subkeys, installed secret-management tools, browsers, Electron apps, and DB clients.

The skill is strictly read-only: it never modifies files, disables host-key verification, or reads private keys, WireGuard `.conf` files, raw kubeconfig files, tokens, or secrets.

## Install

```sh
npx skills add mparramont/pqc-workstation-audit@pqc-workstation-audit
```

## License

MIT
