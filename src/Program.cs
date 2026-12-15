using System;
using System.Windows.Forms;
using RdpSafetyHelper.Core;
using RdpSafetyHelper.UI;

namespace RdpSafetyHelper
{
    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            if (args.Length > 0 && args[0] == AdminActions.Flag)
                return AdminActions.Execute(args, RdpPolicy.ThisComputer(), new AdminPrompt());

            Application.Run(new MainForm(args));
            return 0;
        }

        private sealed class AdminPrompt : IAdminPrompt
        {
            private const string Title = "RDP Safety Helper";

            public bool Confirm(string question) =>
                MessageBox.Show(question, Title, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes;

            public void ShowError(string message) =>
                MessageBox.Show(message, Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }
}
