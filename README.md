<div align="center">

<img src="docs/banner.svg" alt="WinAuth — two-factor codes on your PC, no phone needed" width="100%">

<br>

[![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?style=for-the-badge&logo=windows&logoColor=white)](#-download--install)
[![Architectures](https://img.shields.io/badge/x86%20·%20x64%20·%20AMD64%20·%20ARM64-4f8cff?style=for-the-badge)](#-download--install)
[![TOTP](https://img.shields.io/badge/TOTP-RFC%206238-8b5cf6?style=for-the-badge)](#-features)
[![Encryption](https://img.shields.io/badge/AES--256--GCM-scrypt-10b981?style=for-the-badge)](#-security)

[![Release](https://img.shields.io/github/v/release/theleduylamofficialvngpro/WinAuth?include_prereleases&style=flat-square&color=4f8cff)](https://github.com/theleduylamofficialvngpro/WinAuth/releases)
[![Downloads](https://img.shields.io/github/downloads/theleduylamofficialvngpro/WinAuth/total?style=flat-square&color=8b5cf6)](https://github.com/theleduylamofficialvngpro/WinAuth/releases)
[![Stars](https://img.shields.io/github/stars/theleduylamofficialvngpro/WinAuth?style=flat-square&color=f59e0b)](https://github.com/theleduylamofficialvngpro/WinAuth/stargazers)
[![Issues](https://img.shields.io/github/issues/theleduylamofficialvngpro/WinAuth?style=flat-square&color=f43f5e)](https://github.com/theleduylamofficialvngpro/WinAuth/issues)
[![Build](https://img.shields.io/github/actions/workflow/status/theleduylamofficialvngpro/WinAuth/build-exe.yml?style=flat-square&label=build)](https://github.com/theleduylamofficialvngpro/WinAuth/actions)
[![License](https://img.shields.io/github/license/theleduylamofficialvngpro/WinAuth?style=flat-square&color=10b981)](#-license)

**[⬇️ Download](#-download--install)** &nbsp;·&nbsp;
**[✨ Features](#-features)** &nbsp;·&nbsp;
**[📸 Screenshots](#-screenshots)** &nbsp;·&nbsp;
**[📂 Bypass folder](#-the-bypass-folder--authwin-files)** &nbsp;·&nbsp;
**[🔐 Security](#-security)** &nbsp;·&nbsp;
**[🛠️ Build](#️-build-from-source)**

</div>

<br>

## 💡 What is WinAuth?

Most two-factor apps (Google Authenticator, Authy, …) need a phone. **WinAuth puts all of it on your Windows PC**: scan a QR code right off your screen, and your one-time codes are generated locally and stored in an **encrypted vault** protected by a master password.

It is built for people who are always at a computer, want their codes one click away in the system tray, and like to stay in control of their own files and backups.

> [!WARNING]
> Keeping 2FA on the same machine as your passwords weakens the "two devices" idea behind 2FA. Always store each service's **recovery / backup codes** somewhere safe and separate, and read the [Security](#-security) section.

<br>

## 📸 Screenshots

<div align="center">
<img src="docs/app.png" alt="WinAuth: unlock screen, code list and settings" width="100%">
<sub><b>Unlock screen · live codes with countdown rings · settings</b></sub>

<br><br>

<img src="docs/installer.png" alt="WinAuth installer wizard" width="100%">
<sub><b>Installer wizard (license, options, one-click install)</b></sub>
</div>

<br>

## ✨ Features

<table>
<tr>
<td width="33%" valign="top">

### 🔢 Standard TOTP
RFC 6238 codes with **SHA1 / SHA256 / SHA512**, 6–8 digits and a **5–60 s code lifetime**, adjustable per account.

</td>
<td width="33%" valign="top">

### 📷 Scan from screen
Add accounts by scanning a QR code **right on your screen**, opening a QR image, pasting an `otpauth://` link, or typing the key.

</td>
<td width="33%" valign="top">

### 🔄 Google Authenticator import
Scan the *Export accounts* QR (`otpauth-migration://`) and bring all your accounts over at once.

</td>
</tr>
<tr>
<td valign="top">

### 🔒 Encrypted vault
**AES-256-GCM** with a key derived from your master password using **scrypt**.

</td>
<td valign="top">

### 🕑 Network time
Syncs with NTP servers so codes stay correct even if your PC clock drifts.

</td>
<td valign="top">

### 🧰 System tray
Lives in *Show hidden icons*. Click it to open at the bottom of the screen; **✕ only hides** the window.

</td>
</tr>
<tr>
<td valign="top">

### 💾 Automatic backups
A new encrypted backup is written every time a **new** account appears.

</td>
<td valign="top">

### 📂 Bypass folder
Drop `.json`, `.conf` or `.authwin` files in and accounts are added automatically — invalid files are reported clearly.

</td>
<td valign="top">

### 📝 Editable `.authwin`
Export to plain JSON, edit it in Notepad, import it back by drag & drop or double-click.

</td>
</tr>
<tr>
<td valign="top">

### 🧩 Native C modules
`Authenticator.dll`, `Security.dll`, `bypass.dll`, `realtime.dll`, checked against SHA-256 checksums.

</td>
<td valign="top">

### 🚀 Launcher
`Launcher.exe` shows up in *Settings → Apps → Startup* and starts WinAuth hidden in the tray.

</td>
<td valign="top">

### 🎨 Polished UI
Dark theme, 5 accent colours, hide-until-hover codes, a countdown bar that turns red when time is almost up.

</td>
</tr>
</table>

<details>
<summary><b>⌨️ Keyboard shortcuts</b></summary>

| Shortcut | Action |
|---|---|
| `Ctrl` + `L` | Lock the vault |
| `Ctrl` + `F` | Search accounts |
| `Ctrl` + `N` | Add an account manually |

</details>

<br>

## ⬇️ Download & install

Get the installer that matches your PC from **[Releases](https://github.com/theleduylamofficialvngpro/WinAuth/releases)**:

| Your PC | Installer |
|---|---|
| 64-bit Windows (Intel / AMD), the most common | `winauth_installer_x64.exe` |
| 64-bit Windows, alternative name for the same CPU type | `winauth_installer_AMD64.exe` |
| 32-bit Windows | `winauth_installer_x86.exe` |
| Windows on ARM (Surface Pro X, Snapdragon, …) | `winauth_installer_ARM64.exe` |

> [!TIP]
> Not sure which one? Open **Settings → System → About → System type**.

**Steps:** run the installer → accept the **license** → choose a folder (default `C:\Program Files\WinAuth`) → pick options (shortcuts, start with Windows, open `.authwin` files) → **Install**. The installer asks for administrator permission to write to Program Files.

<details>
<summary><b>Silent install / uninstall (command line)</b></summary>

```bat
winauth_installer_x64.exe --silent --dir "D:\Apps\WinAuth"
winauth_installer_x64.exe --silent --startup --no-desktop

"C:\Program Files\WinAuth\uninstall.exe" /S
```

Options: `--dir <folder>` · `--startup` · `--no-desktop` · `--no-startmenu` · `--no-assoc`.
A normal uninstall asks whether to **keep your accounts and backups**; `/S` always keeps them.

</details>

<br>

## 🚀 Quick start

1. **First launch:** create a *master password* (at least 8 characters). ⚠️ If you forget it, **nobody can recover your data**.
2. Click **＋ Add account → Scan QR code on screen** while a service's 2FA setup page is showing its QR code.
3. Click a card to **copy its code**. The clipboard is cleared after 30 seconds, and the code never lands in Windows clipboard history (`Win` + `V`).
4. Close the window to send WinAuth to the **tray**; click its icon under *Show hidden icons* to bring it back.

<br>

## 📦 What gets installed

```text
C:\Program Files\WinAuth
├── uninstall.exe        🗑️  uninstaller (asks whether to keep your data)
├── WinAuth.exe          🛡️  the app
├── Launcher.exe         🚀  startup entry (starts hidden in the tray)
├── Structure.txt        📄  this layout, installed for reference
├── bin\
│   ├── Authenticator.dll    generates & verifies one-time codes
│   ├── Security.dll         SHA-256, secure random, memory wipe, verifies the other DLLs
│   ├── bypass.dll           validates accounts that arrive from files
│   ├── realtime.dll         network time (SNTP)
│   ├── integrity.sha256     checksums written by the installer
│   └── assets\              icons (.ico / .png)
├── backup\              💾  vault_<date>_<time>.winbak, saved when a new account appears
└── bypass\              📂  drop account files here
```

Your encrypted accounts live in `%APPDATA%\WinAuth\vault.bin`.

<br>

## 📂 The bypass folder & `.authwin` files

Drop a file into `bypass\` (or drag it onto the window, or double-click a `.authwin` file) and WinAuth adds its accounts as soon as it is unlocked.

| Field | Required | Default | Example |
|---|:---:|---|---|
| `issuer` | ✅ | — | `GitHub` |
| `secret` (Secret Key) | ✅ | — | `JBSWY3DPEHPK3PXP` |
| `account` | | empty | `you@example.com` |
| `algorithm` | | `SHA1` | `SHA1` · `SHA256` · `SHA512` |
| `digits` | | `6` | `6` · `7` · `8` |
| `period` (Code lifetime) | | `30` s | `5` … `60` |

<table>
<tr>
<th>JSON / <code>.authwin</code></th>
<th><code>.conf</code></th>
</tr>
<tr>
<td valign="top">

```json
{
  "accounts": [
    {
      "issuer": "GitHub",
      "account": "you@example.com",
      "secret": "JBSWY3DPEHPK3PXP",
      "algorithm": "SHA1",
      "digits": 6,
      "period": 30
    }
  ]
}
```

</td>
<td valign="top">

```ini
# one [section] per account
[GitHub]
account   = you@example.com
secret    = JBSWY3DPEHPK3PXP
algorithm = SHA1
digits    = 6
period    = 30
```

</td>
</tr>
</table>

### ⚠️ When a file has a problem

Files are imported **all or nothing**. If anything is missing or wrong, such as no issuer, a secret that is not valid Base32 (or too short, under 16 characters), an unknown algorithm like MD5, or digits / lifetime out of range, then **no account from that file is added**. WinAuth shows every problem, writes them to `bypass\errors.txt`, and leaves the file where it is. Fix it and WinAuth retries automatically.

```text
bad.json · account #1: Issuer is required but missing.
bad.json · account #1: Secret Key is not valid Base32 (use only A-Z and 2-7).
bad.json · account #1: Algorithm 'MD5' is not supported (use SHA1, SHA256 or SHA512).
bad.json · account #1: Digits must be 6, 7 or 8 (got 9).
```

> [!NOTE]
> A successfully imported file is **deleted** (it contains plain-text secrets). You can turn this off in *Settings*. Files whose names start with `_` (like `_example.json`) are ignored.

> [!CAUTION]
> **`.authwin` files contain your secret keys UNENCRYPTED.** Export one only when you need it, keep it private, and delete it afterwards. For a protected copy use **Export encrypted backup (.wab)**.

<br>

## 💾 Backups & restore

- Whenever a **new** account is added (manually, by QR, by import or through `bypass\`), WinAuth saves `vault_<date>_<time>.winbak` into `backup\`. It is an **encrypted** snapshot of your vault, so restoring needs the master password you had at that time.
- The **newest 30** backups are kept; older ones are removed. Adding an account that already exists does not create a backup.
- **Restore:** menu **⋮ → Restore from automatic backup…**
- Editing or deleting accounts, and changing the master password, do **not** create a new backup.
- Backups live on the same PC. Now and then use **⋮ → Export encrypted backup (.wab)** and keep a copy elsewhere.

<br>

## 🔐 Security

| Area | How it works |
|---|---|
| Vault encryption | **AES-256-GCM**, fresh random 12-byte nonce on every save |
| Key from password | **scrypt** (N = 2¹⁵, r = 8, p = 1) with a 16-byte salt |
| Clipboard | Copied codes clear after 30 s (configurable) and are **excluded from Win+V history and the cloud clipboard** |
| Auto-lock | After 5 idle minutes (configurable), and optionally when hidden to the tray |
| DLL integrity | The installer records SHA-256 of the 4 DLLs; `Security.dll` verifies them at start-up and a modified DLL is **not loaded** |
| Network | Only asks `time.cloudflare.com`, `time.windows.com` and `pool.ntp.org` for the time. **No account data ever leaves your PC** |
| Uninstaller | Never follows links, and only deletes a folder that really is a WinAuth install |

**Know the limits**

- The integrity check *detects* modified files; it cannot stop someone who already has administrator rights.
- Malware on your PC can read codes while the vault is unlocked. No same-machine 2FA tool can prevent that.
- The project has **not been independently security-audited**. Judge the risk for accounts that matter.

Found a vulnerability? Please report it privately through [Security Advisories](https://github.com/theleduylamofficialvngpro/WinAuth/security/advisories/new) instead of a public issue.

<br>

## 🏗️ Architecture

```mermaid
flowchart LR
    subgraph App["WinAuth.exe (Python + Qt)"]
        UI["UI · system tray"]
    end
    UI --> A["Authenticator.dll<br/>TOTP SHA1 / 256 / 512"]
    UI --> S["Security.dll<br/>SHA-256 · random · integrity"]
    UI --> B["bypass.dll<br/>validate accounts"]
    UI --> R["realtime.dll<br/>NTP"]
    F["bypass folder<br/>.json .conf .authwin"] --> B
    UI --> V[("vault.bin<br/>AES-256-GCM")]
    UI --> K[("backup folder<br/>*.winbak")]
    L["Launcher.exe"] -->|"--startup"| UI
```

If a DLL is missing, WinAuth keeps working with a built-in Python fallback and says so under **Settings → Native modules**.

<br>

## 🛠️ Build from source

```bash
git clone https://github.com/theleduylamofficialvngpro/WinAuth.git
cd WinAuth
```

**Run from source (development)**

```bat
run.bat
```

**Build the installers.** You need Windows and a Python 3.10+ of the **same architecture** as the installer you want (x86 needs 32-bit Python, ARM64 needs ARM64 Python). If it is missing, the script offers to install it with `winget`.

| Double-click | Produces |
|---|---|
| `build_x64.bat` | `dist\winauth_installer_x64.exe` |
| `build_x86.bat` | `dist\winauth_installer_x86.exe` |
| `build_AMD64.bat` | `dist\winauth_installer_AMD64.exe` |
| `build_ARM64.bat` | `dist\winauth_installer_ARM64.exe` |
| `build_all.bat` | x64 + x86 + ARM64 in one go |

Prefer the cloud? Open **Actions → Build installers → Run workflow** and download the installers from *Artifacts*.

<details>
<summary><b>What the build does</b></summary>

1. `tools/build_native.py` cross-compiles the 4 DLLs, `Launcher.exe` and `uninstall.exe` (C) for x86 / x64 / ARM64 with **Zig** (`pip install ziglang`).
2. `PyInstaller` packs `WinAuth.exe`.
3. `tools/make_payload.py` gathers everything, plus the license and templates, into `payload/`.
4. `PyInstaller` packs the installer (payload inside, administrator rights requested).

The x86 build uses **PyQt5** because PyQt6 has no 32-bit Windows build; `qtcompat.py` hides the difference between the two. If Zig cannot be installed, `build.py` falls back to the pre-built binaries in `prebuilt/`.

</details>

<br>

## 🌐 Example verification server

`server_example.py` is a tiny 2FA server for trying out an integration: it issues `otpauth://` links (paste them into WinAuth) and verifies codes.

```bash
python server_example.py                       # listens on 127.0.0.1:8787

curl -X POST localhost:8787/enroll -d '{"user":"bob","issuer":"MyApp","period":30}'
curl -X POST localhost:8787/verify -d '{"user":"bob","code":"123456"}'
```

It allows ±1 time-step of clock drift, accepts each code **only once**, and locks a user for a minute after 5 wrong tries. It is an example: for real use encrypt the secrets and put it behind HTTPS.

<br>

## 🗂️ Repository layout

```text
WinAuth/
├── authenticator.py        the app (UI, tray, backup, bypass, …)
├── authcore.py             TOTP, encrypted vault, QR / Google Authenticator import
├── importer.py             reads & validates .json / .conf / .authwin files
├── native.py               loads the DLLs (with a Python fallback)
├── qtcompat.py             PyQt5 / PyQt6 compatibility
├── server_example.py       example verification server
├── native/                 C sources: 4 DLLs, Launcher.exe, uninstall.exe
├── installer/              installer (PyQt), license, Structure.txt template
├── tools/                  build_native · make_payload · make_icons
├── assets/                 icons
├── docs/                   README images
├── prebuilt/               pre-built native binaries (fallback)
├── build.py · build_*.bat  build scripts
└── .github/workflows/      GitHub Actions: builds the installers
```

<br>

## ❓ FAQ

<details>
<summary><b>My codes are rejected / the time is off</b></summary>

Open **⚙ Settings → Clock → Sync now**. If the chip at the top says *Local clock*, no time server could be reached and the Windows clock is being used, so sync Windows time (Settings → Time & language) too.

</details>

<details>
<summary><b>Can I change how long a code lives?</b></summary>

Yes, from **5 to 60 seconds**: set the default for new accounts in *Settings*, or change a single account from its card menu → *Edit*. Big services (Google, GitHub, …) use **30 seconds**; only change it when your own service or server uses the same value.

</details>

<details>
<summary><b>I forgot my master password</b></summary>

There is no way to recover it. Use each service's backup codes to sign in again and set WinAuth up from scratch.

</details>

<details>
<summary><b>Windows SmartScreen warns me about the installer</b></summary>

The installer is not code-signed, so SmartScreen may show *“Windows protected your PC”*. Only run files from the official Releases page (or ones you built yourself), then choose *More info → Run anyway*.

</details>

<details>
<summary><b>Where is my data, and how do I remove it?</b></summary>

The vault is `%APPDATA%\WinAuth\vault.bin`; backups and bypass files are in the install folder. `uninstall.exe` asks whether to delete your data as well.

</details>

<br>

## 🤝 Contributing

Issues and pull requests are welcome. For bigger changes please open an issue first to discuss. When touching the C code in `native/`, keep the RFC 6238 test vectors for SHA1 / SHA256 / SHA512 passing.

## 📜 License

Released under the **MIT** license. See [`installer/LICENSE.txt`](installer/LICENSE.txt).

<br>

<div align="center">

Made with ❤️ for everyone who is tired of reaching for their phone.

**[⬆ Back to top](#)**

</div>
