using System;
using System.Diagnostics;
using System.Net.Http;
using System.Threading.Tasks;
using System.Windows.Forms;
using RdpSafetyHelper.Core;

namespace RdpSafetyHelper.UI
{
    /// <summary>The Help button and its menu.</summary>
    internal static class HelpMenu
    {
        private const string Title = "Check for updates";

        public static Button MakeButton(Func<Task> checkForUpdates)
        {
            var menu = new ContextMenuStrip { Font = Theme.Body, ShowImageMargin = false };
            menu.Items.Add("Check for &updates...", null, async (_, _) => await checkForUpdates());
            menu.Items.Add("&About RDP Safety Helper", null, (_, _) => ShowAbout(menu.SourceControl?.FindForm()));
            var button = Theme.MakeButton("&Help");
            button.AccessibleRole = AccessibleRole.ButtonDropDown;
            button.Click += (_, _) => menu.Show(button, 0, button.Height);
            button.Disposed += (_, _) => menu.Dispose();
            return button;
        }

        private static void ShowAbout(IWin32Window? owner)
        {
            using var dialog = new AboutDialog();
            dialog.ShowDialog(owner);
        }

        /// <summary>Tells the user how their version compares, and opens the download page if they want it.</summary>
        public static void ShowResult(IWin32Window owner, AppRelease newest)
        {
            var current = UpdateCheck.CurrentVersion;
            if (!newest.IsNewerThan(current))
            {
                MessageBox.Show(owner, $"You have the newest version ({current}).", Title, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            var kind = newest.IsPrerelease ? " It is marked as a pre-release." : "";
            OfferPage(owner, $"Version {newest.Version} is available. You have {current}.{kind}", newest.Page, MessageBoxIcon.Information);
        }

        public static void ShowProblem(IWin32Window owner, Exception problem)
        {
            var reason = problem is TaskCanceledException ? "GitHub didn't answer in time."
                : problem is HttpRequestException { InnerException: { } inner } ? inner.Message
                : problem.Message;
            OfferPage(owner, "Could not check for updates.\n" + reason, UpdateCheck.ReleasesPage, MessageBoxIcon.Warning);
        }

        private static void OfferPage(IWin32Window owner, string message, string page, MessageBoxIcon icon)
        {
            if (MessageBox.Show(owner, message + "\n\nOpen the download page?", Title, MessageBoxButtons.YesNo, icon) == DialogResult.Yes)
                Process.Start(page);
        }
    }
}
