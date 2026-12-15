using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;

namespace RdpSafetyHelper.Core
{
    /// <summary>How an administrator step talks to the person at the PC.</summary>
    public interface IAdminPrompt
    {
        bool Confirm(string question);
        void ShowError(string message);
    }

    /// <summary>Runs the few changes that need administrator rights in a separate, elevated process.</summary>
    public static class AdminActions
    {
        public const string Flag = "--admin";
        private const int Finished = 0;
        private const int Failed = 1;
        private const int UserCancelled = 1223;

        /// <summary>The elevated process asks its own questions and shows its own errors.</summary>
        public static async Task RunElevated(string action, X509Certificate2? certificate = null)
        {
            // The certificate travels as an argument because the administrator may be another
            // account, which can't see this user's certificates. It holds no private key.
            var argument = certificate is null ? "" : " " + Convert.ToBase64String(certificate.RawData);
            var start = new ProcessStartInfo(Assembly.GetExecutingAssembly().Location, $"{Flag} {action}{argument}")
            {
                UseShellExecute = true,
                Verb = "runas",
            };
            await Task.Run(() =>
            {
                try
                {
                    using var process = Process.Start(start) ?? throw new InvalidOperationException("The change could not be started.");
                    process.WaitForExit();
                }
                catch (Win32Exception ex) when (ex.NativeErrorCode == UserCancelled)
                {
                    // The user said no to the Windows administrator prompt, so there is nothing to do.
                }
            });
        }

        public static int Execute(string[] args, RdpPolicy policy, IAdminPrompt prompt)
        {
            try
            {
                switch (args.Length > 1 ? args[1] : "")
                {
                    case "trust" when args.Length == 3:
                        Trust(Parse(args[2]), policy, prompt);
                        return Finished;
                    case "untrust" when args.Length == 3:
                        Untrust(Parse(args[2]), policy);
                        return Finished;
                    case "old-dialog-on" when args.Length == 2:
                        if (prompt.Confirm(
                            "Go back to the old warning window on this PC?\n\nThis weakens protection against phishing with RDP files, for everyone who uses this PC. "
                            + "Microsoft says a future update may ignore this setting."))
                            policy.SetOldDialog(true);
                        return Finished;
                    case "old-dialog-off" when args.Length == 2:
                        policy.SetOldDialog(false);
                        return Finished;
                    default:
                        throw new ArgumentException("Unknown administrator action.");
                }
            }
            catch (Exception ex)
            {
                prompt.ShowError("The change was not completed: " + ex.Message);
                return Failed;
            }
        }

        private static X509Certificate2 Parse(string encoded) => new(Convert.FromBase64String(encoded));

        private static void Trust(X509Certificate2 certificate, RdpPolicy policy, IAdminPrompt prompt)
        {
            var problem = Certificates.TrustProblem(certificate);
            var needsRoot = problem is not null;
            if (!Certificates.IsCurrent(certificate))
                throw new InvalidOperationException("This certificate has expired or is not valid yet.");
            if (needsRoot && !Certificates.IsLimitedSelfSigned(certificate))
                throw new InvalidOperationException(problem + " Install the issuer's certificate first.");
            if (!prompt.Confirm(TrustQuestion(certificate, needsRoot)))
                return;

            policy.Trust(certificate);
            if (!needsRoot)
                return;
            try
            {
                policy.RecordAddedRoot(certificate);
                ChangeRootStore(store => store.Add(certificate));
            }
            catch
            {
                policy.ForgetAddedRoot(certificate);
                policy.Untrust(certificate);
                throw;
            }
        }

        private static string TrustQuestion(X509Certificate2 certificate, bool needsRoot) =>
            $"Trust \"{Certificates.DisplayName(certificate)}\" on this PC?\n\nSHA-256: {Certificates.Sha256(certificate)}\n\n"
            + "RDP files signed with this certificate will then open with no warning, for everyone who uses this PC. "
            + "Anyone who gets to use its private key could reach this PC's drives and other resources that way."
            + (needsRoot
                ? "\n\nBecause the certificate is self-signed, it will also be added to this PC's trusted root certificates. Programs signed with it will be trusted too."
                : "");

        private static void Untrust(X509Certificate2 certificate, RdpPolicy policy)
        {
            policy.Untrust(certificate);
            // A root certificate that someone else installed is left alone.
            if (!policy.HasAddedRoot(certificate))
                return;
            ChangeRootStore(store => store.Remove(certificate));
            policy.ForgetAddedRoot(certificate);
        }

        private static void ChangeRootStore(Action<X509Store> change)
        {
            using var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadWrite);
            change(store);
        }
    }
}
