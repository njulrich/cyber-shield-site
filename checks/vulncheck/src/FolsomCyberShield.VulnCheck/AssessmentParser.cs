namespace FolsomCyberShield.VulnCheck;

public static class AssessmentParser
{
    private static readonly string[] RemoteNeedles =
    {
        "anydesk", "teamviewer", "screenconnect", "connectwise", "splashtop", "rustdesk",
        "logmein", "realvnc", "tightvnc", "ultravnc", "chrome remote desktop", "vnc"
    };

    public static DevicePicture Parse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        var picture = new DevicePicture
        {
            Platform = ReadString(root, "platform"),
            DeviceLabel = ReadString(root, "deviceLabel"),
            Sample = root.TryGetProperty("sample", out var sample) && sample.ValueKind == JsonValueKind.True
        };
        if (root.TryGetProperty("header", out var header))
        {
            if (picture.DeviceLabel.Length == 0)
            {
                picture.DeviceLabel = ReadString(header, "deviceLabel");
            }
            picture.SignedInUser = ReadString(header, "signedInUser");
            picture.ElevatedAs = ReadString(header, "elevatedAs");
            if (picture.SignedInUser.Length > 0)
            {
                picture.IdentityTokens.Add(picture.SignedInUser);
            }
            if (picture.ElevatedAs.Length > 0 &&
                !picture.ElevatedAs.Equals("not elevated", StringComparison.OrdinalIgnoreCase))
            {
                picture.IdentityTokens.Add(picture.ElevatedAs);
            }
        }
        if (picture.Platform.Equals("windows", StringComparison.OrdinalIgnoreCase))
        {
            ParseWindows(root, picture);
        }
        else
        {
            ParseMac(root, picture);
        }
        CollectionNotes.Add(root, picture);
        VisitSections.Add(root, picture);
        return picture;
    }

    private static void ParseWindows(JsonElement root, DevicePicture picture)
    {
        var os = Obj(root, "os");
        picture.ComputerName = ReadString(os, "ComputerName");
        AddIdentity(picture, picture.ComputerName);
        AddIdentity(picture, ReadString(os, "UserName"));
        AddIdentity(picture, ReadString(os, "RegisteredOwner"));
        var bios = ReadString(os, "BiosSerial");
        var board = ReadString(os, "BoardSerial");
        if (bios.Length >= 5)
        {
            picture.Serials.Add(bios);
            AddIdentity(picture, bios);
        }
        if (board.Length >= 5)
        {
            picture.Serials.Add(board);
            AddIdentity(picture, board);
        }
        if (os.TryGetProperty("Adapters", out var adapters))
        {
            foreach (var adapter in Objects(adapters))
            {
                AddIdentity(picture, ReadString(adapter, "Mac"));
                if (adapter.TryGetProperty("IPs", out var ips))
                {
                    foreach (var ip in Strings(ips))
                    {
                        AddIdentity(picture, ip);
                    }
                }
            }
        }

        var caption = ReadString(os, "Caption");
        var display = ReadString(os, "DisplayVersion");
        var build = ReadString(os, "Build");
        var edition = ReadString(os, "EditionId");
        var catalog = ProductCatalog.Windows(caption, display, build, edition);
        var version = catalog.Uncertain ? build : "10.0." + build.Trim();
        var ended = ReadString(os, "Status").Equals("Ended", StringComparison.OrdinalIgnoreCase);
        picture.Os = new SoftwareTarget
        {
            PlainName = catalog.PlainName,
            Version = version,
            Software = JoinSoftware(catalog.PlainName, version),
            Uncertain = catalog.Uncertain,
            Reason = catalog.Uncertain ? catalog.Reason : "",
            Cpe = catalog.Uncertain ? null : CpeOrNull(catalog, version),
            EolSlug = "windows",
            EolKeys = string.IsNullOrWhiteSpace(display) ? Array.Empty<string>() : new[] { display.ToLowerInvariant() },
            EditionGroup = ProductCatalog.EditionGroup(edition, caption),
            AssessmentSupportEnded = ended,
            AssessmentSupportSummary = ReadString(os, "Summary"),
            AssessmentSupportDate = ReadString(os, "EndDate")
        };
        if (!catalog.Uncertain)
        {
            picture.OsHint = new OsHint(catalog.Vendor, catalog.Product);
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var products = Obj(root, "software");
        if (products.TryGetProperty("Products", out var list))
        {
            foreach (var product in Objects(list))
            {
                AddSoftware(picture, ReadString(product, "Name"), ReadString(product, "Version"), seen);
            }
        }

        AddWindowsConfig(root, picture);
    }

    private static void AddWindowsConfig(JsonElement root, DevicePicture picture)
    {
        var device = picture.DeviceLabel;
        var updates = Obj(root, "updates");
        var count = ReadInt(updates, "Count");
        if (count > 0)
        {
            var mode = ReadString(updates, "Mode");
            var modeText = mode == "offline" ? "offline list" : mode == "online" ? "live list" : "list";
            picture.Config.Add(FindingRow.Config(
                device,
                $"There are {count} pending Windows updates ({modeText}).",
                $"Windows Update ({count} pending)",
                "Medium",
                "Updates are waiting on this PC. Some waiting updates close security holes.",
                "Review the list with the client and install the updates they approve. This tool does not download or install them."));
        }

        var av = Obj(root, "antivirus");
        if (av.ValueKind == JsonValueKind.Object)
        {
            if (ReadBool(av, "RealTimeProtection") == false)
            {
                picture.Config.Add(FindingRow.Config(device, "Real-time protection is off.", "Antivirus real-time protection (off)", "High",
                    "New threats are not blocked as files are opened.",
                    "Turn real-time protection back on in Windows Security. This tool does not change that setting."));
            }
            var age = ReadInt(av, "SignatureAgeDays");
            if (age > 7)
            {
                picture.Config.Add(FindingRow.Config(device, $"Defender signatures are {age} days old.", $"Microsoft Defender signatures ({age} days old)", "Medium",
                    "Defender's virus list is old, so it can miss newer threats.",
                    "Open Windows Security and check for protection updates. This tool does not start a scan or change Defender."));
            }
        }

        var firewall = Obj(root, "firewall");
        if (firewall.TryGetProperty("Profiles", out var profiles))
        {
            foreach (var profile in Objects(profiles))
            {
                var name = ReadString(profile, "Name");
                if (ReadBool(profile, "Enabled") == false)
                {
                    picture.Config.Add(FindingRow.Config(device, $"{name} firewall profile is off.", $"Windows Firewall {name} profile (off)", "High",
                        "A firewall profile that is off does not block unsolicited connections on that network.",
                        "Turn the firewall profile back on. This tool does not change firewall settings."));
                }
                if (name.Equals("Public", StringComparison.OrdinalIgnoreCase) &&
                    ReadString(profile, "DefaultInbound").Equals("Allow", StringComparison.OrdinalIgnoreCase) &&
                    ReadBool(profile, "Enabled") != false)
                {
                    picture.Config.Add(FindingRow.Config(device, "Public firewall profile allows inbound connections by default.", "Windows Firewall Public profile (inbound allow)", "High",
                        "On a public network, inbound connections are allowed unless a rule blocks them.",
                        "Set the public profile to block inbound connections by default."));
                }
            }
        }

        var bitlocker = Obj(root, "bitlocker");
        if (ReadString(bitlocker, "CheckStatus").Equals("needs admin", StringComparison.OrdinalIgnoreCase))
        {
            picture.Config.Add(FindingRow.Config(device, "BitLocker needs admin.", "BitLocker (needs admin)", "verify",
                "The encryption state could not be read without an administrator window.",
                "Run the check again from an administrator PowerShell window. The script still does not turn BitLocker on."));
        }
        if (bitlocker.TryGetProperty("Volumes", out var volumes))
        {
            foreach (var volume in Objects(volumes))
            {
                var mount = ReadString(volume, "Mount");
                if (mount.Length == 0)
                {
                    mount = "a drive";
                }
                var protection = ReadString(volume, "Protection");
                if (protection.Equals("Off", StringComparison.OrdinalIgnoreCase))
                {
                    picture.Config.Add(FindingRow.Config(device, $"BitLocker off on {mount}.", $"BitLocker on {mount} (Off)", "High",
                        "If the computer is lost or stolen, the files on this drive can be read.",
                        "Turn on BitLocker (device encryption) and keep the recovery key somewhere the client can get to it later."));
                }
                else if (protection.Equals("Unknown", StringComparison.OrdinalIgnoreCase))
                {
                    picture.Config.Add(FindingRow.Verify(device, $"BitLocker on {mount}", "BitLocker status was not readable."));
                }
            }
        }

        if (ReadBool(Obj(root, "smb1"), "Enabled") == true)
        {
            picture.Config.Add(FindingRow.Config(device, "SMBv1 is enabled.", "SMBv1 (enabled)", "High",
                "SMBv1 is an old file-sharing protocol with well-known weaknesses.",
                "Turn SMBv1 off unless a very old device on the network cannot work without it."));
        }

        var rdp = Obj(root, "rdp");
        if (ReadBool(rdp, "Enabled") == true && ReadBool(rdp, "Nla") == false)
        {
            picture.Config.Add(FindingRow.Config(device, "Remote Desktop is on and Network Level Authentication is off.", "Remote Desktop (on, NLA off)", "High",
                "Someone can try to sign in over the network before they prove who they are.",
                "Turn Remote Desktop off if it is not needed. If it is needed, turn Network Level Authentication on."));
        }
        else if (ReadBool(rdp, "Enabled") == true)
        {
            picture.Config.Add(FindingRow.Config(device, "Remote Desktop is on.", "Remote Desktop (on)", "Medium",
                "Remote Desktop lets someone sign in to this PC over the network.",
                "Turn it off if it is not needed. If it is needed, keep Network Level Authentication on and use a strong password."));
        }

        var secure = Obj(root, "secureBoot");
        if (ReadString(secure, "CheckStatus").Equals("needs admin", StringComparison.OrdinalIgnoreCase))
        {
            picture.Config.Add(FindingRow.Verify(device, "Secure Boot", "Secure Boot could not be read without an administrator window."));
        }
        else if (ReadBool(secure, "Enabled") == false)
        {
            picture.Config.Add(FindingRow.Config(device, "Secure Boot is off.", "Secure Boot (off)", "Medium",
                "The PC can start from something other than the trusted operating system.",
                "Turn Secure Boot on in the firmware if this PC supports it."));
        }

        var tpm = Obj(root, "tpm");
        var present = ReadBool(tpm, "Present");
        var ready = ReadBool(tpm, "Ready");
        if (present == false || (present == true && ready == false))
        {
            picture.Config.Add(FindingRow.Config(device, "TPM is missing or not ready.", "TPM (not ready)", "Medium",
                "BitLocker and some Windows security features want a working TPM.",
                "Check that the TPM is enabled in firmware. This tool does not change firmware settings."));
        }

        AddScreenLock(picture, Obj(root, "screenLock"));
        AddRemoteTools(picture, root);
    }

    private static void AddScreenLock(DevicePicture picture, JsonElement screen)
    {
        if (screen.ValueKind != JsonValueKind.Object)
        {
            return;
        }
        var idle = ReadNullableInt(screen, "InactivityTimeoutSeconds");
        var timeout = ReadNullableInt(screen, "EffectiveTimeoutSeconds");
        var secure = ReadBool(screen, "SaverSecure");
        var policyLocks = idle is >= 1 and <= 900;
        if (!policyLocks)
        {
            var noSaver = timeout is null or 0;
            if (noSaver && secure != true)
            {
                picture.Config.Add(FindingRow.Config(picture.DeviceLabel, "Screen lock does not look configured.", "Screen lock (not configured)", "Medium",
                    "Someone at the keyboard can open the computer after the screen turns off.",
                    "Require a password shortly after the screen blanks, within 15 minutes."));
            }
            else if (secure != true)
            {
                picture.Config.Add(FindingRow.Config(picture.DeviceLabel, "Screensaver is not set to require a password.", "Screensaver (no password)", "Medium",
                    "Someone at the keyboard can open the computer after the screensaver starts.",
                    "Set the screensaver to require a password, or require sign-in after a short idle time."));
            }
            if (timeout is > 900)
            {
                picture.Config.Add(FindingRow.Config(picture.DeviceLabel, "Screen lock timeout is longer than 15 minutes.", "Screen lock (over 15 minutes)", "Low",
                    "The computer stays unlocked for a long time after it is left alone.",
                    "Shorten the lock timeout to 15 minutes or less."));
            }
        }
        if (idle is > 900)
        {
            picture.Config.Add(FindingRow.Config(picture.DeviceLabel, "The inactivity lock is longer than 15 minutes.", "Inactivity lock (over 15 minutes)", "Low",
                "The computer stays unlocked for a long time after it is left alone.",
                "Shorten the inactivity lock to 15 minutes or less."));
        }
    }

    private static void AddRemoteTools(DevicePicture picture, JsonElement root)
    {
        if (!root.TryGetProperty("remoteTools", out var tools))
        {
            return;
        }
        // One ordered dictionary can be a JSON object or a one-item array, depending on
        // how Windows PowerShell 5.1 wrapped it. A list of key names is ignored.
        foreach (var tool in Objects(tools))
        {
            var name = ReadString(tool, "Name");
            if (name.Length == 0)
            {
                name = ReadString(tool, "Key");
            }
            if (name.Length == 0)
            {
                continue;
            }
            var version = ReadString(tool, "Version");
            var installed = ReadBool(tool, "Installed") == true;
            var running = ReadBool(tool, "Running") == true;
            var how = installed && running ? "installed and running" : running ? "running" : "installed";
            var software = string.IsNullOrEmpty(version) ? $"{name} ({how})" : $"{name} {version} ({how})";
            picture.Config.Add(FindingRow.Config(picture.DeviceLabel, $"{name} is {how}.", software, running ? "High" : "Medium",
                "This program can let someone else use the computer from another location.",
                "If the client does not use it, uninstall it. If they do, close it when the visit is over and use a strong password."));
        }
    }

    private static void ParseMac(JsonElement root, DevicePicture picture)
    {
        var osText = ReadString(root, "os");
        var versionMatch = Regex.Match(osText, @"macOS(?:\s+[A-Za-z]+)?\s+(\d+\.\d+(?:\.\d+)?)", RegexOptions.IgnoreCase);
        var version = versionMatch.Success ? versionMatch.Groups[1].Value : "";
        var computer = MatchLine(osText, @"Computer name:\s*(.+)");
        var user = MatchLine(osText, @"User name:\s*(.+)");
        var serial = MatchLine(osText, @"Serial number:\s*(.+)");
        picture.ComputerName = computer;
        AddIdentity(picture, computer);
        AddIdentity(picture, user);
        if (serial.Length >= 5)
        {
            picture.Serials.Add(serial);
            AddIdentity(picture, serial);
        }
        var catalog = string.IsNullOrEmpty(version)
            ? new CatalogMatch("macOS", "o", "apple", "macos", "macos", true, "The macOS version was not found in the collection report.")
            : ProductCatalog.MacOs(version);
        var major = version.Split('.')[0];
        picture.Os = new SoftwareTarget
        {
            PlainName = "macOS",
            Version = version,
            Software = string.IsNullOrEmpty(version) ? "macOS" : "macOS " + version,
            Uncertain = catalog.Uncertain,
            Reason = catalog.Reason,
            Cpe = catalog.Uncertain ? null : CpeOrNull(catalog, version),
            EolSlug = "macos",
            EolKeys = string.IsNullOrEmpty(major) ? Array.Empty<string>() : new[] { major },
            EditionGroup = ""
        };
        if (!catalog.Uncertain)
        {
            picture.OsHint = new OsHint("apple", "macos");
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (root.TryGetProperty("apps", out var apps))
        {
            foreach (var app in Objects(apps))
            {
                var name = ReadString(app, "name");
                var appVersion = ReadString(app, "version");
                AddSoftware(picture, name, appVersion, seen);
                if (IsRemoteName(name))
                {
                    var software = string.IsNullOrEmpty(appVersion) ? $"{name} (installed)" : $"{name} {appVersion} (installed)";
                    picture.Config.Add(FindingRow.Config(picture.DeviceLabel, $"{name} is installed.", software, "Medium",
                        "This program can let someone else use the computer from another location.",
                        "If the client does not use it, uninstall it. If they do, close it when the visit is over and use a strong password."));
                }
            }
        }

        var device = picture.DeviceLabel;
        var fileVault = ReadString(root, "fileVault");
        if (Regex.IsMatch(fileVault, @"filevault is off", RegexOptions.IgnoreCase))
        {
            picture.Config.Add(FindingRow.Config(device, "FileVault is off.", "FileVault (off)", "High",
                "If the Mac is lost or stolen, the disk can be read.",
                "Turn on FileVault and store the recovery key somewhere the client can reach."));
        }
        var firewall = ReadString(root, "firewall");
        if (Regex.IsMatch(firewall, @"firewall is disabled|State = 0", RegexOptions.IgnoreCase))
        {
            picture.Config.Add(FindingRow.Config(device, "The firewall is off.", "macOS firewall (off)", "High",
                "A firewall that is off does not block unsolicited connections to this Mac.",
                "Turn on the macOS firewall in System Settings. This tool does not change that setting."));
        }
        var gatekeeper = ReadString(root, "gatekeeper");
        if (Regex.IsMatch(gatekeeper, @"gatekeeper:.*disabled", RegexOptions.IgnoreCase))
        {
            picture.Config.Add(FindingRow.Config(device, "Gatekeeper is off.", "Gatekeeper (off)", "High",
                "The Mac can open apps that Apple has not checked.",
                "Turn Gatekeeper back on so the Mac warns before opening unknown apps."));
        }
        if (Regex.IsMatch(gatekeeper, @"System Integrity Protection status:\s*disabled", RegexOptions.IgnoreCase))
        {
            picture.Config.Add(FindingRow.Config(device, "System Integrity Protection is off.", "System Integrity Protection (off)", "High",
                "Parts of the system that are normally protected can be changed.",
                "Turn System Integrity Protection back on from recovery. This tool does not change it."));
        }
        var screen = ReadString(root, "screenLock");
        if (Regex.IsMatch(screen, @"askForPassword:\s*0", RegexOptions.IgnoreCase) ||
            Regex.IsMatch(screen, @"idleTime seconds:\s*0", RegexOptions.IgnoreCase))
        {
            picture.Config.Add(FindingRow.Config(device, "Screen lock does not look configured.", "Screen lock (not configured)", "Medium",
                "The screen does not ask for a password, so anyone at the desk can open it.",
                "Require a password immediately after the screen saver or the display sleeps."));
        }
        var sharing = ReadString(root, "sharing");
        if (Regex.IsMatch(sharing, @"port 22 is listening|Remote Login:\s*on", RegexOptions.IgnoreCase))
        {
            picture.Config.Add(FindingRow.Config(device, "Remote Login (SSH) looks on.", "Remote Login (on)", "Medium",
                "Remote Login accepts network sign-ins on this Mac.",
                "Turn off Remote Login if the client does not use it."));
        }
        if (Regex.IsMatch(sharing, @"DiscoverableMode:\s*Everyone|AirDrop is set to Everyone", RegexOptions.IgnoreCase))
        {
            picture.Config.Add(FindingRow.Config(device, "AirDrop is set to Everyone.", "AirDrop (Everyone)", "Medium",
                "Anyone nearby can try to send files to this Mac.",
                "Set AirDrop to Contacts Only, or turn it off."));
        }
        if (Regex.IsMatch(sharing, @"Internet Sharing:\s*Enabled = 1", RegexOptions.IgnoreCase))
        {
            picture.Config.Add(FindingRow.Config(device, "Internet Sharing is on.", "Internet Sharing (on)", "Medium",
                "This Mac is sharing its network connection.",
                "Turn Internet Sharing off unless the client is using it on purpose."));
        }
    }

    private static void AddSoftware(DevicePicture picture, string name, string version, HashSet<string> seen)
    {
        var catalog = ProductCatalog.Match(name);
        if (catalog is null)
        {
            return;
        }
        var software = JoinSoftware(catalog.PlainName, version);
        if (!seen.Add(software))
        {
            return;
        }
        var uncertain = catalog.Uncertain || string.IsNullOrWhiteSpace(version) || !CpeRequest.SafeVersion(version);
        var reason = catalog.Uncertain
            ? catalog.Reason
            : string.IsNullOrWhiteSpace(version)
                ? "No version was collected, so this was not sent to NVD."
                : "The version text is not a single version number, so it was not sent to NVD.";
        var major = Major(version);
        picture.Software.Add(new SoftwareTarget
        {
            PlainName = catalog.PlainName,
            Version = version,
            Software = software,
            Uncertain = uncertain,
            Reason = uncertain ? reason : "",
            Cpe = uncertain ? null : CpeOrNull(catalog, version),
            EolSlug = uncertain ? null : catalog.EolSlug,
            EolKeys = major.Length == 0 ? Array.Empty<string>() : new[] { major }
        });
    }

    private static CpeRequest? CpeOrNull(CatalogMatch catalog, string version) =>
        CpeRequest.TryForInstalled(catalog.Part, catalog.Vendor, catalog.Product, version, out var request) ? request : null;

    private static string JoinSoftware(string plain, string version) =>
        string.IsNullOrWhiteSpace(version) ? plain : plain + " " + version.Trim();

    private static string Major(string version)
    {
        if (!VersionComparer.TryParse(version, out var parts) || parts.Length == 0)
        {
            return "";
        }
        return parts[0].ToString(CultureInfo.InvariantCulture);
    }

    private static bool IsRemoteName(string name)
    {
        var lower = name.ToLowerInvariant();
        return RemoteNeedles.Any(needle => needle == "vnc" ? Regex.IsMatch(lower, @"\bvnc\b") : lower.Contains(needle, StringComparison.Ordinal));
    }

    private static void AddIdentity(DevicePicture picture, string value)
    {
        if (!string.IsNullOrWhiteSpace(value) && value.Trim().Length >= 3)
        {
            picture.IdentityTokens.Add(value.Trim());
        }
    }

    private static string MatchLine(string text, string pattern)
    {
        var match = Regex.Match(text, pattern, RegexOptions.IgnoreCase);
        return match.Success ? match.Groups[1].Value.Trim() : "";
    }

    private static JsonElement Obj(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) ? value : default;

    /// <summary>
    /// A collection of records is a JSON array, or one object when PowerShell emitted a single ordered dictionary without brackets.
    /// String entries (a dictionary that was enumerated into its keys) are skipped.
    /// </summary>
    private static IEnumerable<JsonElement> Objects(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            yield return element;
            yield break;
        }
        if (element.ValueKind != JsonValueKind.Array)
        {
            yield break;
        }
        foreach (var item in element.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.Object)
            {
                yield return item;
            }
        }
    }

    private static IEnumerable<string> Strings(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.String)
        {
            var text = element.GetString();
            if (!string.IsNullOrWhiteSpace(text))
            {
                yield return text;
            }
            yield break;
        }
        if (element.ValueKind != JsonValueKind.Array)
        {
            yield break;
        }
        foreach (var item in element.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(item.GetString()))
            {
                yield return item.GetString()!;
            }
        }
    }

    private static string ReadString(JsonElement element, string name)
    {
        if (element.ValueKind != JsonValueKind.Object || !element.TryGetProperty(name, out var value))
        {
            return "";
        }
        return value.ValueKind switch
        {
            JsonValueKind.String => value.GetString() ?? "",
            JsonValueKind.Number => value.ToString(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            _ => ""
        };
    }

    private static int ReadInt(JsonElement element, string name)
    {
        if (element.ValueKind != JsonValueKind.Object || !element.TryGetProperty(name, out var value))
        {
            return 0;
        }
        if (value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var number))
        {
            return number;
        }
        return value.ValueKind == JsonValueKind.String && int.TryParse(value.GetString(), out var parsed) ? parsed : 0;
    }

    private static int? ReadNullableInt(JsonElement element, string name)
    {
        if (element.ValueKind != JsonValueKind.Object || !element.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }
        if (value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var number))
        {
            return number;
        }
        return value.ValueKind == JsonValueKind.String && int.TryParse(value.GetString(), out var parsed) ? parsed : null;
    }

    private static bool? ReadBool(JsonElement element, string name)
    {
        if (element.ValueKind != JsonValueKind.Object || !element.TryGetProperty(name, out var value))
        {
            return null;
        }
        if (value.ValueKind == JsonValueKind.String)
        {
            var text = value.GetString()?.Trim().ToLowerInvariant();
            if (text is "true" or "1" or "yes")
            {
                return true;
            }
            if (text is "false" or "0" or "no")
            {
                return false;
            }
            return null;
        }
        return value.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            _ => null
        };
    }
}
