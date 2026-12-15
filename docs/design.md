# RDP Safety Helper: design

Approved 2026-12-15 (IT version).

## Why

Since the April 2026 update, Windows warns every time an RDP file is opened, and
shows "Unknown publisher" for unsigned files. IT needs a quick way to check RDP
files, turn off risky sharing, and sign them.
Source: https://learn.microsoft.com/windows-server/remote/remote-desktop-services/remotepc/understanding-security-warnings

## Approaches

| Approach | Trade-off |
|---|---|
| **C# WinForms on .NET Framework 4.8 (chosen)** | One small EXE, nothing to install on Windows 11 |
| PowerShell GUI | Quicker to write, often blocked by script policy |
| Modern .NET app | Very large EXE or a separate runtime |

## What it does

1. **Check:** address, publisher, requested resources, warning signs.
2. **Clean:** writes a copy with every redirection explicitly off, except those ticked.
3. **Sign:** signs the copy with `rdpsign.exe`, then verifies the result itself.
4. **Trust (admin):** adds `sha256:<thumbprint>` to the `TrustedCertThumbprints` policy.
5. **Old dialog (admin, Advanced):** sets or removes `RedirectionWarningDialogVersion`.

## Rules

- Never connects, never changes an original, never overwrites an existing file.
- Never signs a file until its address is confirmed.
- Never claims that a file is safe.
- Only the admin actions elevate; the window itself runs as a normal user.

## Changed after review

- The copy never keeps `authentication level:i:0` (connect without an identity check). It uses 2 (ask first).
- Risky settings that stay in a signed copy are listed at the confirm step.
- Files with repeated settings are not copied, because the real value is unclear.
- Help > Check for updates is the only network use. It runs on request, reads the GitHub release list
  (the "latest" address skips pre-releases), and only opens a page built from the checked version number.
- Importing uses Windows' own wizard, so the app never handles the file's password.
- rdpsign also looks in the whole-PC Personal store. Those certificates are listed only if the key opens.
- Certificate checks use no network. The elevated process asks for confirmation itself.
- Only root certificates this program added are removed when trust is undone.

## Changed in 1.0.2

- Any setting that is not on a list of ordinary ones is shown before signing.
- What is still shared is listed at the confirm step.
- Text that is signed is shown in full, or the file can't be signed.
- Unproven publisher names are marked "(not confirmed)".

## Facts checked on Windows 11 (build 26200)

- `rdpsign /sha256` needs the **SHA-1** thumbprint. The SHA-256 hash gives 0x80092004.
- `rdpsign` can print "successfully signed" when it did not sign, so output is not trusted.
- The signature does not cover camera, microphone, location, or USB redirection.
- Trusted publisher entries without a prefix are read as SHA-1, which is being retired.
- A trusted publisher's files open with no warning at all.
