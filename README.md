<p align="center">
  <img src="docs/assets/hero.svg" alt="SecureOS - a capability-based secure operating system written in Rust" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: GPL v3" src="https://img.shields.io/badge/license-GPLv3-blue.svg"></a>
  <img alt="Language: Rust" src="https://img.shields.io/badge/language-Rust-orange.svg">
  <img alt="Status: experimental" src="https://img.shields.io/badge/status-experimental-red.svg">
  <img alt="Platform: x86_64 UEFI" src="https://img.shields.io/badge/platform-x86__64%20UEFI-lightgrey.svg">
</p>

<p align="center">
  <b>English</b> · <a href="README.fa.md">فارسی</a>
</p>

---

**SecureOS** is an experimental operating system written from scratch in Rust. Its goal is simple to say and hard to do: **an OS where every program can only do what it was explicitly allowed to do** - and that can still run the apps people actually use, from Linux, Android and Windows.

> ⚠️ SecureOS is a research and learning project. It has **not** been security audited. Do not use it for real data yet.

## Table of contents

- [Why SecureOS?](#why-secureos)
- [What works today](#what-works-today)
- [Architecture](#architecture)
- [Screenshots](#screenshots)
- [Security design](#security-design)
- [Roadmap](#roadmap)
- [Ideas we are exploring](#ideas-we-are-exploring)
- [Build and run](#build-and-run)
- [How it is built](#how-it-is-built)
- [Creators and contact](#creators-and-contact)
- [License](#license)

## Why SecureOS?

In Linux and Windows, a program you run usually gets **everything your user account can touch**: all your files, the network, your other apps. One bug in one app, or one driver, can expose the whole machine.

SecureOS starts from the opposite rule:

| | Linux / Windows | SecureOS |
|---|---|---|
| Kernel design | Monolithic / hybrid: drivers run inside the kernel | **Microkernel**: drivers, file system, network and desktop are isolated user programs |
| Who can do what | Based on the *user* | Based on **capabilities** given to each *program* |
| A text editor can read... | every file of the user | **only the one file you opened** |
| Program start | runs if it exists | runs only if its **Ed25519 signature** is valid |
| Disk | encryption optional | **every 4 KB block encrypted and authenticated**; tampering is detected |
| Language | mostly C / C++ | **Rust** (memory-safe by default) |

None of these ideas are new on their own - they come from seL4, L4, QNX, Fuchsia, gVisor, Qubes OS and Flatpak portals. SecureOS combines them into one small system with a familiar desktop and a safe AI assistant.

## What works today

**Kernel and boot**
- 🧩 Rust microkernel: capabilities with badges, IPC, shared memory, scheduler, NX memory protection
- 🔏 Secure boot: every program is checked with Ed25519 before it runs (a tampered program is refused at every boot, as a self-test)
- 🖥️ UEFI boot at any screen resolution

**Storage**
- 🔐 Encrypted file system (fs v3): XChaCha20-Poly1305 per 4 KB block, block number bound into the authentication
- 🚨 Tamper detection: a flipped bit or a wiped crypto-table entry is reported as `TAMPER DETECTED` (tested with a 4 MB file)
- 📁 Real folders, per-app roots: each app sees only its own part of the disk

**Desktop (GNOME-like)**
- 🔑 Graphical login screen: the passphrase goes only to the file server, never to any app; locked out after 3 wrong tries
- 🪟 Compositor with windows, Activities overview, dock, top bar
- 📝 Apps: Terminal, Files, Text Editor, Settings (with a *Privacy & Security* panel listing every program's permissions)
- 🚪 File portal: open a file from Files and the Text Editor gets access to **that file only**

**Compatibility**
- 🐧 Unmodified Alpine Linux `busybox vi` runs under `linuxd`, a user-space supervisor (gVisor-style)

**Security guardian and AI**
- 🛡️ Security guardian: the kernel records security events in a log apps cannot write; the guardian raises on-screen alerts (invalid signature, program killed, disk tampering, permission abuse). It observes only - it cannot kill or change anything
- 🌐 TCP/IP networking with a **per-app firewall**
- 🤖 Local AI assistant (Ollama): a normal, restricted app with no file access. It can only *request* typed tools; sensitive ones need your click in a dialog the assistant cannot see or press; every action goes to an audit log. Prompt-injection replies are shown as text, never executed

## Architecture

<p align="center">
  <img src="docs/assets/architecture.svg" alt="Architecture diagram" width="100%">
</p>

The kernel only does the basics: memory, scheduling, messages and permission checks. Everything else is a separate program, started with a fixed list of capabilities. Messages carry a **badge** set by the kernel, so the receiver always knows who is talking and nobody can pretend to be someone else.

## Screenshots

| Login | Security alerts |
|---|---|
| ![Login screen](docs/screenshots/login.png) | ![Guardian alerts](docs/screenshots/guardian-alerts.png) |
| **AI assistant asks for permission** | **Audit log of every assistant action** |
| ![Permission dialog](docs/screenshots/assistant-permission.png) | ![Audit log](docs/screenshots/assistant-audit.png) |
| **Portal: the editor cannot open other files** | **TCP: fetching a page from the host** |
| ![Portal denial](docs/screenshots/portal-denied.png) | ![HTTP over TCP](docs/screenshots/tcp-http.png) |

## Security design

1. **Least privilege everywhere.** A program has no rights by default. The kernel gives it a fixed list: e.g. *send to the file server as badge 3*, *use I/O ports 0x1F0-0x1F7*.
2. **Unforgeable identity.** Badges are set by the kernel, not by the sender.
3. **Only signed code runs.** Ed25519 over every program image.
4. **Data at rest is authenticated, not just encrypted.** Any change on disk is detected.
5. **The user decides.** Sensitive actions (like an AI changing settings) need a real click in a dialog drawn by the compositor.
6. **Small programs hold the power.** The disk passphrase and the only disk-unlock capability live in a tiny separate `login` program (the compositor only draws dots). The assistant's tool requests go to a small `broker` that applies the policy and writes the audit log; the compositor still performs a sensitive action only after the user's click, so even the broker cannot skip the user.
7. **Observe, then alert.** The guardian has read-only access to the kernel's security log. Even if it were fooled, it cannot act.
8. **AI is untrusted by design.** The assistant runs with fewer rights than any other app; a prompt injection can at worst produce a bad *suggestion*.

## Roadmap

<p align="center">
  <img src="docs/assets/roadmap.svg" alt="Roadmap" width="100%">
</p>

1. **Secure base + desktop** - done.
2. **Security guardian + safe AI assistant** - guardian, TCP and assistant v1 done; next: persistent audit log, AI as a read-only security *advisor*.
3. **Internet, safely** - DHCP, DNS, TLS from audited crates; internet as a per-app permission; `spm` package manager for verified Alpine packages.
4. **Hybrid compatibility** - more Linux (fork/exec, shared libraries, Wayland GUI apps), then Android and Windows apps in isolated virtual machines with our kernel as the hypervisor (Qubes-style).

Also planned: faster disk I/O (batched port I/O or DMA), multi-core, a TPM-sealed disk key, and Persian as a typing language.

## Ideas we are exploring

- **Permission timeline** - Settings shows *when* each app got each permission and lets you revoke it, like a bank statement for capabilities.
- **Expiring capabilities** - tools given to the AI assistant last for one task and then disappear.
- **Formal checks of the core** - verify the capability and IPC code with Rust verification tools (Kani, Prusti).
- **Reproducible, transparent releases** - anyone can rebuild the image and get the same bytes; releases are listed in a public signed log.
- **Per-app storage keys** - each app's data encrypted with its own key, so even the shell cannot read it without a portal.
- **Rollback protection** - a monotonic counter (TPM) so an attacker cannot restore an older copy of the disk.

Have a better idea? Open an issue or contact us below.

## Build and run

Requirements: Rust nightly with the `x86_64-unknown-none` target (`rustup target add x86_64-unknown-none`), Python 3, VirtualBox 7, Git Bash (on Windows).

```bash
# 1. The Linux demo program is not stored in this repository.
#    Download Alpine's busybox-static package, verify it, and place the binary at:
#    third_party/bin/busybox   (see tools/apk/verify_apk.py)

# 2. Build, sign (a new key pair is created in keys/ on first run) and boot in VirtualBox:
RES=1280x800 bash tools/run-vbox.sh
```

The first boot formats the encrypted disk; the test passphrase used during development is `correct horse` - change it for anything real. Your private signing key stays in `keys/` and is never committed (see `.gitignore`).

## How it is built

SecureOS is also an experiment in **AI-assisted systems programming**. Most code is written by an AI model from precise specifications, then reviewed line by line by another AI (Claude) acting as supervisor and security reviewer, which also writes the most sensitive kernel and wiring code itself. Every feature is tested in a real virtual machine with screenshots. The specifications are in `tools/prompts/`. Cryptography always comes from audited crates, never from generated code.

## Creators and contact

Created by **mehrzero** and **codedast**.

We welcome criticism, suggestions and ideas:

- 📧 mehrzero@gmail.com
- 📧 codedast@gmail.com
- 💬 Telegram: [@mehrzero](https://t.me/mehrzero)

## License

SecureOS is free software: you can redistribute it and/or modify it under the terms of the **GNU General Public License v3.0**. See [LICENSE](LICENSE).

Third-party crates keep their own licenses (MIT / Apache-2.0, compatible with GPLv3). Alpine `busybox` is GPLv2 and is not distributed in this repository.
