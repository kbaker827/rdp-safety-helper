<img src="assets/logo.png" alt="" width="96" height="96">

# RDP Safety Helper

[![Buy Me a Coffee](https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png)](https://buymeacoffee.com/goofoo)

Checks Remote Desktop (RDP) files, makes copies with local sharing turned off, and signs
the copies so people see your organization's name instead of "Unknown publisher".

Based on Microsoft's
[Understanding security warnings when opening Remote Desktop files](https://learn.microsoft.com/windows-server/remote/remote-desktop-services/remotepc/understanding-security-warnings).

![The main window, with a suspicious file selected and its warnings listed](docs/images/main-window.png)

## What's new

### 1.2.0

- Added **Import certificate** to Certificate setup, for a certificate from your own certificate authority
  or a public issuer. It opens the Windows import wizard, so the app never sees the file's password.
- Certificates installed for the whole PC are listed too, if your account can use their private key.

### 1.1.0

- Added a Help menu.
- **Check for updates** tells you if there is a newer version and offers to open the download page.
- **About** shows the version, what the app does and a link to this page.
- Fixed column headings that were squashed until a file was added.

### 1.0.2

Security fixes:

- Unusual settings, such as one that can redirect the connection to another computer, are listed before you sign.
- Program commands are shown in full. A file with an extremely long setting can't be signed.
- A publisher name that can't be proven is marked "(not confirmed)".
- More kinds of invisible characters in an address block signing.
- The confirm step lists what is still shared, and says if the file came from the internet.

Other changes:

- Added an app icon.
- Fixed a crafted file that could freeze the window.
- Fixed a damaged certificate that could stop the app from starting.
- Fixed Certificate setup switching "Don't sign" back to signing.
- Fixed garbled accented names in copies of older files.
- An expired certificate can no longer be added to the PC's trusted list.

### 1.0.1

- First version: checks RDP files, makes copies with local sharing turned off, and signs them.
- Released under the MIT license.
- Has known security problems. Use 1.0.2 or later.

## Use it

1. Download `RdpSafetyHelper.exe` from [Releases](https://github.com/kbaker827/rdp-safety-helper/releases) and open it.
   The EXE runs on Windows 11 with nothing to install.
2. Drop RDP files or folders on the window. Nothing is changed yet.
3. Choose a certificate next to **Sign as**. A trusted code-signing certificate is picked for you.
4. Click **Make safer copies** and tick the computers you recognize.

   <img src="docs/images/confirm-computers.png" alt="The confirm window, listing what to check before signing a suspicious file" width="500">

Copies go in a `Safe RDP files` folder next to each original. Originals are never changed.

To keep something on, such as the clipboard, select the file and tick it under **Keep sharing**.

## Updates

**Help > Check for updates** asks GitHub for the list of versions and offers to open the download
page if there is a newer one. It runs only when you click it, and it never downloads or replaces
the EXE itself. The app doesn't use the network for anything else.

## Certificates

You need a certificate to sign files. One from your own certificate authority or a public issuer
is the better choice, because other PCs can already trust it. You can also create one in the app.

<img src="docs/images/certificate-setup.png" alt="The Certificate setup window" width="500">

### Use a certificate you already have

This can come from your own certificate authority or a public issuer.

1. Click **Certificate setup...**, then **Import certificate...**, and choose the `.pfx` or `.p12` file.
2. Follow the Windows wizard. Keep **Current User** and the automatic store choice. Windows asks for
   the file's password, and the app never sees it.
3. Close the setup window. The certificate is selected next to **Sign as**.

It must include its private key, not be expired, and be meant for code signing or server authentication.

You don't need to import a certificate that is already in your Personal store. One installed for the
whole PC is listed too, if your account is allowed to use its private key. Keys on a USB token should
also work once Windows shows the certificate in your Personal store, but that hasn't been tested.

### Create one in the app

1. Click **Certificate setup...**, then **Create self-signed...**.
2. Type your organization's name. This is the name people will see. Click **Create**.
3. Close the setup window. The new certificate is selected next to **Sign as**.

It lasts three years. Its private key can't be exported, so it can't be backed up or moved to
another PC. If you lose that PC or Windows account, create a new certificate and have your PCs
trust that one instead.

### Get it trusted

People see a warning on your signed files until their PC trusts the certificate. These buttons
are in **Certificate setup**:

- **One PC:** click **Trust on this PC...**. It needs administrator rights and applies to everyone
  who uses that PC. A self-signed certificate is also added to the PC's trusted root certificates.
- **Many PCs, with Group Policy:**
  1. Click **Copy Group Policy entry** and paste it into this setting. Separate several entries with commas.

     > Computer Configuration > Administrative Templates > Windows Components > Remote Desktop
     > Services > Remote Desktop Connection Client > Specify thumbprints of certificates
     > representing trusted .rdp publishers

  2. If the certificate is self-signed, click **Save for other PCs...** and add the saved file to
     Trusted Root Certification Authorities on those PCs. The file doesn't contain the private key.

Files from a trusted publisher open **without a warning**, so protect the PC and account that hold
the private key. Trust entries use SHA-256, which needs a recent Windows update on each PC.

## Limits

- It points out warning signs. It can't prove that a file is safe.
- A signature doesn't cover the camera, microphone, location or USB settings.
- It doesn't check whether a certificate has been revoked. That would mean contacting addresses
  named in a file that may be hostile.

## Status

Checking, cleaning and signing are tested. The administrator actions (trusting a certificate,
undoing that, and the old warning window) have not been tested on a real PC yet. Try them on
a test PC first.

## Build and test

Needs the .NET SDK on Windows.

```powershell
dotnet test tests\RdpSafetyHelper.Tests.csproj
dotnet build src\RdpSafetyHelper.csproj -c Release -o dist
```

`assets\make-icon.ps1` draws the icon and logo.

## License

[MIT](LICENSE)
