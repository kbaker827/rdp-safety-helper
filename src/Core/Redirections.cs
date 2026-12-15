using System;
using System.Collections.Generic;
using System.Linq;

namespace RdpSafetyHelper.Core
{
    /// <summary>One local resource that an RDP file can share with the remote computer.</summary>
    public sealed record Redirection(
        string Id, string Label, string Risk, bool IsHighRisk,
        IReadOnlyList<RdpSetting> Off, IReadOnlyList<RdpSetting> On, bool IsOnWhenMissing)
    {
        public bool Controls(RdpSetting setting) => Off.Any(o => o.Is(setting.Name));

        public bool IsMissingFrom(RdpFile file) => !file.Settings.Any(Controls);

        public bool IsRequestedBy(RdpFile file)
        {
            var present = file.Settings.Where(Controls).ToList();
            return present.Count == 0 ? IsOnWhenMissing : present.Any(IsSwitchedOn);
        }

        private static bool IsSwitchedOn(RdpSetting setting)
        {
            var value = setting.Value.Trim();
            return value.Length > 0 && !(int.TryParse(value, out var number) && number == 0);
        }

        public RdpFile TurnOff(RdpFile file) =>
            Off.Aggregate(file, (f, s) => f.With(s.Name, s.Type, s.Value));

        /// <summary>Keeps the file's own choice (such as one drive letter) if it already asks for this.</summary>
        public RdpFile TurnOn(RdpFile file)
        {
            var isExplicit = file.Settings.Any(s => On.Any(o => o.Is(s.Name)));
            return isExplicit && IsRequestedBy(file)
                ? file
                : On.Aggregate(file, (f, s) => f.With(s.Name, s.Type, s.Value));
        }
    }

    public static class Redirections
    {
        private static Redirection Switch(string id, string setting, string label, string risk, bool high, bool onWhenMissing = false) =>
            new(id, label, risk, high,
                new[] { new RdpSetting(setting, 'i', "0") }, new[] { new RdpSetting(setting, 'i', "1") }, onWhenMissing);

        private static Redirection List(string id, string setting, string label, string risk, bool high) =>
            new(id, label, risk, high,
                new[] { new RdpSetting(setting, 's', "") }, new[] { new RdpSetting(setting, 's', "*") }, false);

        // "On when missing" follows Microsoft's list of supported RDP properties, except for the
        // clipboard and printers. The list says off, but they are treated as on to be cautious.
        public static IReadOnlyList<Redirection> All { get; } = new[]
        {
            new Redirection("drives", "Drives",
                "The remote computer can read, change and plant files on this PC's drives and mapped network drives.", true,
                new[] { new RdpSetting("drivestoredirect", 's', ""), new RdpSetting("redirectdrives", 'i', "0") },
                new[] { new RdpSetting("drivestoredirect", 's', "*") }, false),
            Switch("clipboard", "redirectclipboard", "Clipboard",
                "The remote computer can read what you copy, including passwords, and change what you paste.", true, onWhenMissing: true),
            Switch("smartcards", "redirectsmartcards", "Smart cards / Windows Hello for Business",
                "The remote computer could use your credentials to sign in to other systems as you.", true, onWhenMissing: true),
            Switch("webauthn", "redirectwebauthn", "Security keys and passkeys (WebAuthn)",
                "A remote computer could show sign-in prompts on this PC to phish your approval.", true, onWhenMissing: true),
            Switch("microphone", "audiocapturemode", "Microphone",
                "The remote computer can record sound around you.", true),
            List("camera", "camerastoredirect", "Cameras",
                "The remote computer can see and record through your camera.", true),
            Switch("location", "redirectlocation", "Location",
                "The remote computer can learn where this device is.", false),
            Switch("printers", "redirectprinters", "Printers",
                "The remote computer can send print jobs to your printers.", false, onWhenMissing: true),
            Switch("ports", "redirectcomports", "Serial and parallel ports",
                "The remote computer can talk to equipment connected to these ports.", false, onWhenMissing: true),
            Switch("pos", "redirectposdevices", "Point-of-service devices",
                "The remote computer can read from or interfere with scanners and receipt printers.", false),
            List("pnp", "devicestoredirect", "Other Plug and Play devices",
                "The remote computer can use other devices connected to this PC.", false),
            List("usb", "usbdevicestoredirect", "Other USB devices (RemoteFX)",
                "The remote computer gets low-level access to USB devices such as storage and security tokens.", true),
        };
    }
}
