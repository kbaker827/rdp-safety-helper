using System;
using System.Collections.Generic;
using System.Linq;

namespace RdpSafetyHelper.Core
{
    /// <summary>
    /// Finds settings that deserve a look before signing. It works from a list of ordinary settings,
    /// so anything new or unknown is shown instead of slipping through.
    /// </summary>
    public static class UnusualSettings
    {
        private const string SecurityLayer = "negotiate security layer";

        // Display, performance and sign-in choices, plus settings the analyzer reports on its own.
        private static readonly HashSet<string> Ordinary = new(StringComparer.OrdinalIgnoreCase)
        {
            "administrative session", "allow desktop composition", "allow font smoothing", "audiomode", "audioqualitymode",
            "autoreconnect max retries", "autoreconnection enabled", "bandwidthautodetect", "bitmapcachepersistenable",
            "bitmapcachesize", "compression", "connect to console", "connection type", "desktop size id", "desktopheight",
            "desktopscalefactor", "desktopwidth", "disable cursor setting", "disable full window drag", "disable menu anims",
            "disable themes", "disable wallpaper", "disableremoteappcapscheck", "displayconnectionbar", "domain",
            "dynamic resolution", "enablerdsaadauth", "enablesuperpan", "enableworkspacereconnect",
            "encode redirected video capture", "gatewaycredentialssource", "gatewayprofileusagemethod", "gatewayusagemethod",
            "keyboardhook", "maximizetocurrentdisplays", "networkautodetect", "pinconnectionbar", "prompt for credentials",
            "prompt for credentials on client", "promptcredentialonce", "public mode", "redirectdirectx",
            "redirected video capture encoding quality", "remoteapplicationicon", "remoteapplicationmode",
            "remoteapplicationname", "remoteappmousemoveinject", "screen mode id", "selectedmonitors", "session bpp",
            "singlemoninwindowedmode", "smart sizing", "span monitors", "superpanaccelerationfactor", "use multimon",
            "username", "videoplaybackmode", "winposstr", "workspace id", "workspaceid",
            "alternate full address", "authentication level", "enablecredsspsupport", "full address", "gatewayhostname",
            "server port", "signature", "signscope",
        };

        public static IReadOnlyList<RdpSetting> Find(RdpFile file) => file.Settings.Where(IsUnusual).ToList();

        public static string Describe(RdpSetting setting)
        {
            var value = TextSafety.Full(setting.Value.Trim());
            switch (setting.Name.ToLowerInvariant())
            {
                case "alternate shell":
                case "remoteapplicationprogram":
                case "remoteapplicationcmdline":
                    return $"A program starts on the remote computer ({setting.Name}): {value}";
                case "kdcproxyname":
                    return "Sign-in goes through a proxy: " + value;
                case "loadbalanceinfo":
                    return $"A connection broker may choose a different computer ({setting.Name}): {value}";
                case SecurityLayer:
                    return $"Remote Desktop is told not to negotiate security ({setting.Name}).";
            }
            if (setting.Name.StartsWith("password ", StringComparison.OrdinalIgnoreCase))
                return $"The file contains a saved password ({setting.Name}).";
            return IsSecret(setting.Name)
                ? $"Unusual setting that may hold a secret: {TextSafety.Clean(setting.Name)}"
                : $"Unusual setting: {TextSafety.Clean(setting.Name)} = {value}";
        }

        private static bool IsUnusual(RdpSetting setting)
        {
            var value = setting.Value.Trim();
            var isOff = value.Length == 0 || (int.TryParse(value, out var number) && number == 0);
            if (setting.Is(SecurityLayer))
                return isOff;
            return !isOff && !Ordinary.Contains(setting.Name) && !Redirections.All.Any(r => r.Controls(setting));
        }

        private static bool IsSecret(string name) =>
            new[] { "password", "token", "auth", "cookie" }.Any(w => name.IndexOf(w, StringComparison.OrdinalIgnoreCase) >= 0);
    }
}
