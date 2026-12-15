using System;
using System.Drawing;
using System.IO;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using System.Windows.Forms;
using RdpSafetyHelper.Core;

namespace RdpSafetyHelper.UI
{
    /// <summary>Certificate setup, publisher trust and the advanced dialog setting.</summary>
    internal sealed class SetupDialog : DialogBase
    {
        private const int TextWidth = 570;
        private readonly RdpPolicy _policy = RdpPolicy.ThisComputer();
        private readonly Label _certificate = MakeParagraph("", Theme.Ink, TextWidth);
        private readonly Label _hint = MakeParagraph(
            "A certificate from your organization or a public issuer works best. Import it if you have it as a file.", Theme.Muted, TextWidth);
        private readonly Label _trust = MakeParagraph("", Theme.Muted, TextWidth);
        private readonly Label _dialog = MakeParagraph("", Theme.Muted, TextWidth);
        private readonly Button _create = Theme.MakeButton("&Create self-signed...");
        private readonly Button _import = Theme.MakeButton("&Import certificate...");
        private readonly Button _trustButton = Theme.MakeButton("Trust");
        private readonly Button _save = Theme.MakeButton("&Save for other PCs...");
        private readonly Button _copy = Theme.MakeButton("Copy &Group Policy entry");
        private readonly Button _dialogButton = Theme.MakeButton("Window");

        public SigningCertificate? Selected { get; private set; }

        public SetupDialog(SigningCertificate? selected) : base("Certificate setup", 620, 540)
        {
            Selected = selected;
            _certificate.Font = Theme.Strong;
            _create.Click += (_, _) => Try(CreateCertificate);
            _import.Click += (_, _) => Try(ImportCertificate);
            _trustButton.Click += async (_, _) => await TryElevated(ChangeTrust);
            _save.Click += (_, _) => Try(SaveCertificate);
            _copy.Click += (_, _) => Try(CopyPolicyEntry);
            _dialogButton.Click += async (_, _) => await TryElevated(() => AdminActions.RunElevated(_policy.IsOldDialogOn ? "old-dialog-off" : "old-dialog-on"));
            FormClosing += (_, e) => e.Cancel = UseWaitCursor;
            var close = Theme.MakeButton("Close", isPrimary: true);
            close.DialogResult = DialogResult.OK;
            var closeRow = MakeRow(close);
            closeRow.Margin = new Padding(0, 24, 0, 0);

            var stack = Theme.MakeStack(20);
            stack.Controls.Add(Theme.MakeLabel("Signing certificate", Theme.Heading, Theme.Ink, 6));
            stack.Controls.Add(_certificate);
            stack.Controls.Add(_hint);
            stack.Controls.Add(MakeRow(_import, _create, _save));
            stack.Controls.Add(MakeHeading("Trusted publisher"));
            stack.Controls.Add(_trust);
            stack.Controls.Add(MakeRow(_trustButton, _copy));
            stack.Controls.Add(MakeHeading("Advanced: old warning window"));
            stack.Controls.Add(_dialog);
            stack.Controls.Add(MakeRow(_dialogButton));
            stack.Controls.Add(closeRow);
            Controls.Add(stack);
            CancelButton = close;
            ShowState();
        }

        private static Label MakeHeading(string text)
        {
            var label = Theme.MakeLabel(text, Theme.Heading, Theme.Ink, 6);
            label.Margin = new Padding(0, 22, 0, 6);
            return label;
        }

        private void ShowState()
        {
            var certificate = Selected?.Certificate;
            var isTrusted = certificate is not null && _policy.IsTrusted(certificate);
            var isOld = _policy.IsOldDialogOn;
            _certificate.Text = Selected?.ToString() ?? "None chosen";
            _trust.Text = certificate is null ? "Choose or create a certificate first."
                : isTrusted ? "This certificate is on this PC's trusted publisher list. Files signed with it open without a warning."
                : "This certificate is not on this PC's trusted publisher list, so signed files still show a warning.";
            _trustButton.Text = isTrusted ? "Stop &trusting on this PC" : "&Trust on this PC...";
            _trustButton.Enabled = _save.Enabled = _copy.Enabled = certificate is not null;
            _dialog.Text = isOld
                ? "This PC is set to use the old, less detailed window. Switch back when you no longer need it."
                : "This PC uses Microsoft's current window. Going back to the old one is only meant as a short-term fix.";
            _dialogButton.Text = isOld ? "Use the c&urrent window again" : "Use the &old window...";
        }

        private void Try(Action action)
        {
            try
            {
                action();
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, ex.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            ShowState();
        }

        private async Task TryElevated(Func<Task> action)
        {
            UseWaitCursor = true;
            foreach (Control control in Controls)
                control.Enabled = false;
            try
            {
                await action();
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, ex.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            UseWaitCursor = false;
            foreach (Control control in Controls)
                control.Enabled = true;
            ShowState();
        }

        private void CreateCertificate()
        {
            using var dialog = new NameDialog();
            if (dialog.ShowDialog(this) != DialogResult.OK)
                return;
            var certificate = Certificates.CreateSelfSigned(dialog.PublisherName);
            Selected = new SigningCertificate(certificate, Certificates.DisplayName(certificate), IsTrusted: false, IsCodeSigning: true);
        }

        private void ImportCertificate()
        {
            using var dialog = new OpenFileDialog { Filter = "Certificate with private key (*.pfx;*.p12)|*.pfx;*.p12", Title = "Import certificate" };
            if (dialog.ShowDialog(this) == DialogResult.OK)
                ImportFile(dialog.FileName);
        }

        private void ImportFile(string path)
        {
            var before = Certificates.FindForSigning();
            CertificateImport.Run(Handle, path);
            var imported = CertificateImport.FindNew(before, Certificates.FindForSigning());
            Selected = imported ?? Selected;
            _hint.Text = imported is not null ? "The imported certificate is ready to use."
                : "No new signing certificate was added. To sign, it needs its private key, must not be expired, and must be meant for "
                + "code signing or server authentication.";
        }

        private async Task ChangeTrust()
        {
            var certificate = Selected!.Certificate;
            await AdminActions.RunElevated(_policy.IsTrusted(certificate) ? "untrust" : "trust", certificate);
            Selected = Selected with { IsTrusted = Certificates.TrustProblem(certificate) is null };
        }

        private void SaveCertificate()
        {
            using var dialog = new SaveFileDialog { Filter = "Certificate (*.cer)|*.cer", FileName = "RDP signing certificate.cer" };
            if (dialog.ShowDialog(this) == DialogResult.OK)
                File.WriteAllBytes(dialog.FileName, Selected!.Certificate.Export(X509ContentType.Cert));
        }

        private void CopyPolicyEntry()
        {
            Clipboard.SetText(RdpPolicy.TrustEntry(Selected!.Certificate));
            MessageBox.Show(this,
                "Copied. Paste it into this Group Policy setting:\n\nComputer Configuration > Administrative Templates > Windows Components > "
                + "Remote Desktop Services > Remote Desktop Connection Client > Specify thumbprints of certificates representing trusted .rdp publishers\n\n"
                + "If the certificate is self-signed, the PCs also need it in Trusted Root Certification Authorities.",
                Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
    }
}
