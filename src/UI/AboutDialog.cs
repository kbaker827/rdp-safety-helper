using System.Diagnostics;
using System.Drawing;
using System.Windows.Forms;
using RdpSafetyHelper.Core;

namespace RdpSafetyHelper.UI
{
    /// <summary>What the app does, who made it and where to find it.</summary>
    internal sealed class AboutDialog : DialogBase
    {
        private const int TextWidth = 420;
        private const int LogoSize = 64;

        public AboutDialog() : base("About RDP Safety Helper", 460, 360)
        {
            var logo = new PictureBox
            {
                Image = Theme.LoadIcon(256).ToBitmap(), SizeMode = PictureBoxSizeMode.Zoom, Size = new Size(LogoSize, LogoSize),
                Margin = new Padding(0, 0, 14, 0), TabStop = false,
            };
            var names = new FlowLayoutPanel { AutoSize = true, FlowDirection = FlowDirection.TopDown, Margin = new Padding(0, 6, 0, 0) };
            names.Controls.Add(Theme.MakeLabel("RDP Safety Helper", Theme.Title, Theme.Ink, 0));
            names.Controls.Add(Theme.MakeLabel($"Version {UpdateCheck.CurrentVersion}", Theme.Body, Theme.Muted, 0));

            var link = new LinkLabel
            {
                Text = UpdateCheck.ProjectPage, AutoSize = true, Font = Theme.Body, LinkColor = Theme.Accent,
                ActiveLinkColor = Theme.AccentHover, Margin = new Padding(0, 0, 0, 12), AccessibleName = "Project page on GitHub",
            };
            link.LinkClicked += (_, _) => Process.Start(UpdateCheck.ProjectPage);
            var close = Theme.MakeButton("Close", isPrimary: true);
            close.DialogResult = DialogResult.OK;

            var stack = Theme.MakeStack(20);
            stack.Controls.Add(MakeRow(logo, names));
            var about = MakeParagraph(
                "Checks Remote Desktop (RDP) files for warning signs, makes copies with local sharing turned off, "
                + "and signs the copies so people see your organization's name instead of \"Unknown publisher\".", Theme.Ink, TextWidth);
            about.Margin = new Padding(0, 14, 0, 12);
            stack.Controls.Add(about);
            stack.Controls.Add(link);
            stack.Controls.Add(Theme.MakeLabel("Designed by goofoo", Theme.Strong, Theme.Ink, 2));
            stack.Controls.Add(Theme.MakeLabel("Free to use under the MIT License.", Theme.Body, Theme.Muted, 8));
            stack.Controls.Add(MakeRow(close));
            Controls.Add(stack);
            AcceptButton = CancelButton = close;
            ActiveControl = close;
        }
    }
}
