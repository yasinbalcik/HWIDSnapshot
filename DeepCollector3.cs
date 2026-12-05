using System.Diagnostics;
using System.Management;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace HwIdSnapshot;

/// <summary>
/// Üçüncü derin katman: storage (WWN/namespace/SMART), registry Enum ağacı,
/// PnP HardwareID, ağ ek (DHCP/IPv6/MAC-spoof), GPU derin, pil/yazıcı/HID,
/// boot/UEFI ek, lisans/hesap kimliği, TPM EK derin, sürücüler.
/// Hepsi SALT-OKUNUR.
/// </summary>
public static class DeepCollector3
{
    // ================= yardımcılar =================

    private static string S(ManagementBaseObject o, string prop)
    {
        try { return o[prop]?.ToString() ?? ""; }
        catch { return ""; }
    }

    private static List<ManagementObject> Query(string scopePath, string wql)
    {
        var list = new List<ManagementObject>();
        var scope = new ManagementScope(scopePath);
        scope.Connect();
        using var searcher = new ManagementObjectSearcher(scope, new ObjectQuery(wql));
        using var col = searcher.Get();
        foreach (ManagementBaseObject o in col)
            list.Add((ManagementObject)o);
        return list;
    }

    private static RegistryKey? Reg(string sub)
    {
        try { return RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(sub); }
        catch { return null; }
    }

    private static string? RegS(RegistryKey? k, string name)
    {
        try
        {
            var v = k?.GetValue(name);
            if (v is byte[] b) return "0x" + Convert.ToHexString(b);
            if (v is string[] arr) return string.Join("; ", arr);
            return v?.ToString();
        }
        catch { return null; }
    }

    private static void Put(List<Entry> list, string key, string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return;
        list.Add(new Entry { Key = key, Value = value.Trim() });
    }

    private static void PutRaw(List<Entry> list, string key, string? value)
    {
        list.Add(new Entry { Key = key, Value = (value ?? "").Trim() });
    }

    // ================= 1) Storage derin: WWN / NVMe namespace / SMART =================

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle h, uint code, IntPtr inBuf, uint inSize,
        IntPtr outBuf, uint outSize, out uint ret, IntPtr overlapped);

    private const uint IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400;

    private static SafeFileHandle OpenDrive(int i)
        => CreateFile($@"\\.\PhysicalDrive{i}", 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);

    private static byte[]? Ioctl(SafeFileHandle h, byte[] input, int outSize)
    {
        IntPtr ip = Marshal.AllocHGlobal(input.Length);
        IntPtr op = Marshal.AllocHGlobal(outSize);
        try
        {
            Marshal.Copy(input, 0, ip, input.Length);
            for (int b = 0; b < outSize; b++) Marshal.WriteByte(op, b, 0);
            if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, ip, (uint)input.Length, op, (uint)outSize, out uint ret, IntPtr.Zero))
                return null;
            var data = new byte[ret];
            Marshal.Copy(op, data, 0, (int)ret);
            return data;
        }
        catch { return null; }
        finally { Marshal.FreeHGlobal(ip); Marshal.FreeHGlobal(op); }
    }

    /// <summary>STORAGE_DEVICE_ID_DESCRIPTOR (PropertyId=2) -> NAA / EUI / T10 / SCSI name.</summary>
    private static byte[]? QueryDeviceId(SafeFileHandle h)
    {
        var q = new byte[8];
        BitConverter.GetBytes((uint)2).CopyTo(q, 0); // StorageDeviceIdProperty
        return Ioctl(h, q, 4096);
    }

    /// <summary>NVMe protocol-specific query (PropertyId=49).</summary>
    private static byte[]? NvmeQuery(SafeFileHandle h, uint dataType, uint requestValue, uint subValue, int len)
    {
        const int protoOffset = 40;
        int outSize = 8 + protoOffset + len;
        var q = new byte[8 + protoOffset];
        void W(int off, uint v) { BitConverter.GetBytes(v).CopyTo(q, off); }
        W(0, 49); W(4, 0); W(8, 3); W(12, dataType); W(16, requestValue); W(20, subValue); W(24, protoOffset); W(28, (uint)len); W(32, 0);

        var data = Ioctl(h, q, outSize);
        if (data is null || data.Length < 8 + protoOffset) return null;
        uint pOff = BitConverter.ToUInt32(data, 24);
        int start = 8 + (int)pOff;
        if (start < 8 || start + len > data.Length) start = 8 + protoOffset;
        if (start + len > data.Length) return null;
        return data[start..(start + len)];
    }

    private static readonly string[] IdTypeName =
    {
        "", "Vendor Specific", "T10 Vendor ID", "NAA (WWN)", "Relative Target Port",
        "Target Port Group", "Logical Unit Group", "MD5 Logical Unit", "SCSI Name String"
    };

    public static List<Entry> CollectStorageDeep()
    {
        var e = new List<Entry>();
        for (int i = 0; i < 16; i++)
        {
            using var h = OpenDrive(i);
            if (h.IsInvalid) continue;
            bool any = false;

            // --- STORAGE_DEVICE_ID (VPD 0x83 / NAA / EUI / SCSI name) ---
            var did = QueryDeviceId(h);
            if (did is not null && did.Length >= 12)
            {
                uint count = BitConverter.ToUInt32(did, 8);
                int off = 12;
                for (uint k = 0; k < count; k++)
                {
                    if (off + 16 > did.Length) break;
                    uint codeSet = BitConverter.ToUInt32(did, off);
                    uint type = BitConverter.ToUInt32(did, off + 4);
                    int idSize = BitConverter.ToUInt16(did, off + 8);
                    int nextOff = BitConverter.ToUInt16(did, off + 10);
                    int idStart = off + 16;
                    if (idSize <= 0 || idStart + idSize > did.Length) break;

                    byte[] idb = did[idStart..(idStart + idSize)];
                    string val = (codeSet == 2 || codeSet == 3)
                        ? Encoding.ASCII.GetString(idb).TrimEnd('\0', ' ')
                        : Convert.ToHexString(idb);

                    string tn = type < (uint)IdTypeName.Length ? IdTypeName[type] : ("Type " + type);
                    Put(e, $"Disk{i} ID {tn}", val);
                    any = true;

                    if (nextOff <= 0) break;
                    off += nextOff;
                }
            }

            // --- NVMe namespace (NGUID/EUI64) ---
            var ns = NvmeQuery(h, 1, 0, 1, 4096);
            if (ns is not null && ns.Length >= 128)
            {
                byte[] nguid = ns[0x68..0x78];
                byte[] eui64 = ns[0x78..0x80];
                if (nguid.Any(b => b != 0))
                {
                    Put(e, $"Disk{i} NVMe NGUID", FormatGuid(nguid));
                    any = true;
                }
                if (eui64.Any(b => b != 0))
                {
                    Put(e, $"Disk{i} NVMe EUI64", Convert.ToHexString(eui64));
                    any = true;
                }
            }

            // --- NVMe namespace list (CNS=2) ---
            var nsl = NvmeQuery(h, 1, 2, 0, 4096);
            if (nsl is not null)
            {
                var ids = new List<string>();
                for (int o = 0; o + 4 <= nsl.Length; o += 4)
                {
                    uint id = BitConverter.ToUInt32(nsl, o);
                    if (id == 0) break;
                    ids.Add(id.ToString());
                }
                if (ids.Count > 0) { Put(e, $"Disk{i} NVMe NSID Listesi", string.Join(", ", ids)); any = true; }
            }

            // --- NVMe SMART / Health ---
            var sm = NvmeQuery(h, 2, 0x02, 0, 512);
            if (sm is not null && sm.Length >= 192)
            {
                int tempK = BitConverter.ToUInt16(sm, 1);
                Put(e, $"Disk{i} NVMe Sicaklik", (tempK - 273.15).ToString("0.0") + " C");
                Put(e, $"Disk{i} NVMe PercentageUsed", sm[5] + " %");
                ulong powerCycles = BitConverter.ToUInt64(sm, 112);
                ulong powerHours = BitConverter.ToUInt64(sm, 128);
                ulong unsafeShut = BitConverter.ToUInt64(sm, 144);
                ulong mediaErr = BitConverter.ToUInt64(sm, 160);
                ulong duw = BitConverter.ToUInt64(sm, 48);
                Put(e, $"Disk{i} NVMe PowerCycles", powerCycles.ToString());
                Put(e, $"Disk{i} NVMe PowerOnHours", powerHours.ToString());
                Put(e, $"Disk{i} NVMe UnsafeShutdowns", unsafeShut.ToString());
                Put(e, $"Disk{i} NVMe MediaErrors", mediaErr.ToString());
                Put(e, $"Disk{i} NVMe DataWritten", (duw * 512000.0 / 1e12).ToString("0.00") + " TB");
                any = true;
            }

            if (!any) { /* bu diskte kapsamlı storage verisi yok (ör. SATA/iSCSI) */ }
        }
        return e;
    }

    private static string FormatGuid(byte[] b16)
        => new Guid(b16).ToString();

    // ================= 2) Registry Enum ağacı =================

    public static List<Entry> CollectEnumTree()
    {
        var e = new List<Entry>();
        var cats = new[] { "SCSI", "HDAUDIO", "STORAGE\\Volume", "SWD", "ROOT", "DISPLAY", "ACPI", "HID" };
        try
        {
            using var enumKey = Reg(@"SYSTEM\CurrentControlSet\Enum");
            if (enumKey is not null)
            {
                foreach (var cat in cats)
                {
                    using var ck = enumKey.OpenSubKey(cat);
                    if (ck is null) continue;
                    foreach (var vendor in ck.GetSubKeyNames())
                    {
                        using var vk = ck.OpenSubKey(vendor);
                        if (vk is null) continue;
                        foreach (var inst in vk.GetSubKeyNames())
                            Put(e, $"{cat}\\{vendor}", inst);
                    }
                }
            }
        }
        catch { }

        try
        {
            using var diskEnum = Reg(@"SYSTEM\CurrentControlSet\Services\Disk\Enum");
            if (diskEnum is not null)
                foreach (var name in diskEnum.GetValueNames())
                    Put(e, "Disk\\Enum " + name, RegS(diskEnum, name));
        }
        catch { }

        try
        {
            using var pm = Reg(@"SYSTEM\CurrentControlSet\Services\partmgr\Enum");
            if (pm is not null)
                foreach (var name in pm.GetValueNames())
                    Put(e, "partmgr\\Enum " + name, RegS(pm, name));
        }
        catch { }

        try
        {
            using var si = Reg(@"SYSTEM\CurrentControlSet\Control\SystemInformation");
            if (si is not null)
                foreach (var name in si.GetValueNames())
                    Put(e, "SystemInformation " + name, RegS(si, name));
        }
        catch { }

        try
        {
            using var scsi = Reg(@"HARDWARE\DEVICEMAP\Scsi");
            if (scsi is not null)
                WalkDevicemap(e, scsi, "DEVICEMAP\\Scsi");
        }
        catch { }

        try
        {
            using var video = Reg(@"HARDWARE\DEVICEMAP\VIDEO");
            if (video is not null)
                foreach (var name in video.GetValueNames())
                    Put(e, "DEVICEMAP\\VIDEO " + name, RegS(video, name));
        }
        catch { }

        return e;
    }

    private static void WalkDevicemap(List<Entry> e, RegistryKey key, string path, int depth = 0)
    {
        if (depth > 4) return;
        foreach (var v in key.GetValueNames())
            Put(e, path + "\\" + v, RegS(key, v));
        foreach (var sub in key.GetSubKeyNames())
        {
            using var sk = key.OpenSubKey(sub);
            if (sk is not null) WalkDevicemap(e, sk, path + "\\" + sub, depth + 1);
        }
    }

    // ================= 3) PnP HardwareID / CompatibleID =================

    public static List<Entry> CollectPnpHardwareIds()
    {
        var e = new List<Entry>();
        foreach (var o in Query(@"root\cimv2", "SELECT * FROM Win32_PnPEntity WHERE PNPDeviceID LIKE 'PCI\\\\%' OR PNPDeviceID LIKE 'USB\\\\%' OR PNPDeviceID LIKE 'HDAUDIO\\\\%'"))
        {
            string id = S(o, "PNPDeviceID");
            if (string.IsNullOrWhiteSpace(id)) continue;
            string shortId = id.Split('\\').Length > 1 ? string.Join("\\", id.Split('\\').Take(2)) : id;

            try
            {
                var hw = o["HardwareID"] as string[];
                if (hw is { Length: > 0 })
                    Put(e, shortId, string.Join(" | ", hw));
            }
            catch { }
        }
        return e;
    }

    // ================= 4) Ağ ek: DHCP / IPv6 / MAC spoof =================

    public static List<Entry> CollectNetworkExtra()
    {
        var e = new List<Entry>();

        try
        {
            using var ifs = Reg(@"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces");
            if (ifs is not null)
            {
                foreach (var guid in ifs.GetSubKeyNames())
                {
                    using var ik = ifs.OpenSubKey(guid);
                    if (ik is null) continue;
                    string? ip = RegS(ik, "DhcpIPAddress");
                    string? clientId = RegS(ik, "DhcpClientIdentifier");
                    string? dns = RegS(ik, "DhcpNameServer") ?? RegS(ik, "NameServer");
                    if (ip is null && clientId is null && dns is null) continue;
                    Put(e, $"Tcpip {guid}", $"IP={ip}  DHCPClientID={clientId}  DNS={dns}");
                }
            }
        }
        catch { }

        // MAC spoof tespiti: net class altında NetworkAddress override
        try
        {
            using var netClass = Reg(@"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}");
            if (netClass is not null)
            {
                foreach (var sub in netClass.GetSubKeyNames())
                {
                    if (!sub.All(char.IsDigit)) continue;
                    using var sk = netClass.OpenSubKey(sub);
                    if (sk is null) continue;
                    string? overrideAddr = RegS(sk, "NetworkAddress");
                    string? netCfg = RegS(sk, "NetCfgInstanceId");
                    if (!string.IsNullOrWhiteSpace(overrideAddr))
                        Put(e, "MAC OVERRIDE (spoof?) " + netCfg, overrideAddr);
                    else
                        Put(e, "NetCfgInstanceId " + sub, netCfg);
                }
            }
        }
        catch { }

        // IPv6 adresleri (link-local EUI-64 dahil)
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                var props = nic.GetIPProperties();
                var v6 = props.UnicastAddresses
                    .Where(a => a.Address.AddressFamily == AddressFamily.InterNetworkV6)
                    .Select(a => a.Address.ToString())
                    .ToList();
                if (v6.Count > 0)
                    Put(e, "IPv6 " + nic.Name, string.Join(", ", v6));
            }
        }
        catch { }

        // Bluetooth radio (best-effort registry)
        try
        {
            using var radio = Reg(@"SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Radio");
            if (radio is not null)
                foreach (var name in radio.GetValueNames())
                    Put(e, "Bluetooth Radio " + name, RegS(radio, name));
        }
        catch { }

        return e;
    }

    // ================= 5) GPU derin =================

    public static List<Entry> CollectGpuDeep()
    {
        var e = new List<Entry>();
        int idx = 0;
        foreach (var o in Query(@"root\cimv2", "SELECT * FROM Win32_VideoController"))
        {
            idx++;
            string name = S(o, "Name");
            string pnp = S(o, "PNPDeviceID");
            Put(e, $"GPU {idx}", name);
            Put(e, $"GPU {idx} PNPDeviceID", pnp);
            Put(e, $"GPU {idx} DriverVersion", S(o, "DriverVersion"));
            Put(e, $"GPU {idx} DriverDate", S(o, "DriverDate"));
            Put(e, $"GPU {idx} VideoProcessor", S(o, "VideoProcessor"));
            Put(e, $"GPU {idx} AdapterRAM", FormatBytes(S(o, "AdapterRAM")));
            Put(e, $"GPU {idx} Mode", S(o, "VideoModeDescription"));
            Put(e, $"GPU {idx} Status", S(o, "Status"));
        }
        return e;
    }

    private static string FormatBytes(string? s)
    {
        if (ulong.TryParse(s, out var b) && b > 0)
            return (b / 1024.0 / 1024.0 / 1024.0).ToString("0.#") + " GB";
        return "";
    }

    // ================= 6) Pil / Yazıcı / HID =================

    public static List<Entry> CollectBatteryPeripherals()
    {
        var e = new List<Entry>();

        try
        {
            foreach (var o in Query(@"root\wmi", "SELECT * FROM BatteryStaticData"))
            {
                string inst = S(o, "InstanceName");
                Put(e, "Battery " + inst, $"Manufacturer={S(o, "ManufactureName")} Serial={S(o, "SerialNumber")} Name={S(o, "DeviceName")} Chemistry={S(o, "Chemistry")} DesignedCapacity={S(o, "DesignedCapacity")}");
            }
        }
        catch { }
        try
        {
            foreach (var o in Query(@"root\cimv2", "SELECT * FROM Win32_Battery"))
                Put(e, "Win32_Battery " + S(o, "Name"), $"DeviceID={S(o, "DeviceID")} Charge={S(o, "EstimatedChargeRemaining")}% Status={S(o, "BatteryStatus")}");
        }
        catch { }

        try
        {
            foreach (var o in Query(@"root\cimv2", "SELECT * FROM Win32_Printer"))
                Put(e, "Printer " + S(o, "Name"), $"Port={S(o, "PortName")} Driver={S(o, "DriverName")} PNP={S(o, "PNPDeviceID")} Default={S(o, "Default")}");
        }
        catch { }

        try
        {
            foreach (var o in Query(@"root\cimv2", "SELECT * FROM Win32_PnPEntity WHERE PNPDeviceID LIKE 'HID\\\\%'"))
            {
                string id = S(o, "PNPDeviceID");
                string last = id.Split('\\').LastOrDefault() ?? "";
                string serial = (last.StartsWith("5&") || last.Contains('&')) ? "" : last;
                Put(e, "HID " + S(o, "Name"), id + (string.IsNullOrEmpty(serial) ? "" : $"  [serial={serial}]"));
            }
        }
        catch { }

        return e;
    }

    // ================= 7) Boot / UEFI ek =================

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint GetFirmwareEnvironmentVariableW(string name, string guid, IntPtr buffer, uint size);

    private const string EfiGlobalGuid = "{8be4df61-93ca-11d2-aa0d-00e098032b8c}";

    private static byte[]? GetEfiVar(string name)
    {
        const int cap = 64 * 1024;
        IntPtr buf = Marshal.AllocHGlobal(cap);
        try
        {
            uint got = GetFirmwareEnvironmentVariableW(name, EfiGlobalGuid, buf, cap);
            if (got == 0) return null;
            var data = new byte[got];
            Marshal.Copy(buf, data, 0, (int)got);
            return data;
        }
        catch { return null; }
        finally { Marshal.FreeHGlobal(buf); }
    }

    public static List<Entry> CollectBootUefi()
    {
        var e = new List<Entry>();

        try
        {
            using var c = Reg(@"SYSTEM\CurrentControlSet\Control");
            Put(e, "SystemBootDevice", RegS(c, "SystemBootDevice"));
            Put(e, "FirmwareBootDevice", RegS(c, "FirmwareBootDevice"));
        }
        catch { }

        foreach (var v in new[] { "SetupMode", "CustomMode", "VendorKeys", "OsIndications" })
        {
            var d = GetEfiVar(v);
            if (d is not null)
                Put(e, $"UEFI {v}", $"{d.Length} bayt  hex={Convert.ToHexString(d, 0, Math.Min(d.Length, 16))}");
        }

        // BCD boot entry GUID (best-effort, yönetici gerekebilir)
        try
        {
            string outp = RunProcess("bcdedit.exe", "/enum {current}", 4000);
            foreach (var raw in outp.Split('\n'))
            {
                var line = raw.Trim();
                if (line.StartsWith("identifier", StringComparison.OrdinalIgnoreCase))
                    Put(e, "BCD Boot Entry GUID", line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries).LastOrDefault());
                else if (line.StartsWith("resumeobject", StringComparison.OrdinalIgnoreCase))
                    Put(e, "BCD ResumeObject", line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries).LastOrDefault());
            }
        }
        catch { }

        return e;
    }

    private static string RunProcess(string exe, string args, int timeoutMs)
    {
        try
        {
            var psi = new ProcessStartInfo(exe, args)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var p = Process.Start(psi);
            if (p is null) return "";
            string o = p.StandardOutput.ReadToEnd();
            p.StandardError.ReadToEnd();
            if (!p.WaitForExit(timeoutMs)) { try { p.Kill(true); } catch { } }
            return o;
        }
        catch { return ""; }
    }

    // ================= 8) Lisans / Hesap kimliği =================

    public static List<Entry> CollectLicenseAccount()
    {
        var e = new List<Entry>();

        try
        {
            foreach (var o in Query(@"root\cimv2", "SELECT * FROM SoftwareLicensingProduct WHERE PartialProductKey IS NOT NULL"))
            {
                Put(e, "Lisans " + S(o, "Name"), $"PartialKey={S(o, "PartialProductKey")} Status={S(o, "LicenseStatus")} Channel={S(o, "ProductKeyChannel")} Grace={S(o, "GracePeriodRemaining")}");
            }
        }
        catch { }

        try
        {
            using var join = Reg(@"SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo");
            if (join is not null)
            {
                foreach (var sub in join.GetSubKeyNames())
                {
                    using var sk = join.OpenSubKey(sub);
                    Put(e, "AzureAD/Intune DeviceID", sub);
                    if (sk is not null)
                    {
                        Put(e, "  IdpDomain", RegS(sk, "IdpDomain"));
                        Put(e, "  TenantId", RegS(sk, "TenantId"));
                        Put(e, "  JoinUserEmail", RegS(sk, "JoinUserEmail"));
                    }
                }
            }
        }
        catch { }

        try
        {
            foreach (var o in Query(@"root\cimv2", "SELECT * FROM Win32_OperatingSystem"))
            {
                Put(e, "LastBootUpTime", S(o, "LastBootUpTime"));
                Put(e, "OS SerialNumber", S(o, "SerialNumber"));
            }
        }
        catch { }

        return e;
    }

    // ================= 9) TPM EK derin (public key hash) =================

    private static string RunPowerShell(string script, int timeoutMs)
    {
        try
        {
            string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
            var psi = new ProcessStartInfo("powershell.exe",
                "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + encoded)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var p = Process.Start(psi);
            if (p is null) return "";
            string o = p.StandardOutput.ReadToEnd();
            p.StandardError.ReadToEnd();
            if (!p.WaitForExit(timeoutMs)) { try { p.Kill(true); } catch { } }
            return o;
        }
        catch { return ""; }
    }

    public static List<Entry> CollectTpmExtra()
    {
        var e = new List<Entry>();
        if (!Elevation.IsAdmin)
        {
            Put(e, "(durum)", "TPM EK derin icin yonetici gerekli (🛡 ile yeniden baslatin)");
            return e;
        }
        const string script = @"
$out = New-Object System.Collections.Generic.List[string]
try {
  $t = Get-Tpm -ErrorAction Stop
  $out.Add('TPM|' + $t.TpmPresent + '|' + $t.TpmReady + '|' + $t.TpmEnabled + '|' + $t.TpmLocked + '|' + $t.ManufacturerIdTxt + '|' + $t.ManufacturerVersion + '|' + $t.ManagedAuthLevel)
} catch {}
try {
  $ek = Get-TpmEndorsementKeyInfo -HashAlgorithm SHA256 -ErrorAction Stop
  foreach ($c in $ek.ManufacturerCertificates) {
    $pub = $c.PublicKey.EncodedKeyValue.RawData
    $h = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($pub)).Replace('-','')
    $out.Add('EK|' + $c.Thumbprint + '|' + $c.Subject + '|' + $c.NotBefore + '|' + $c.NotAfter + '|' + $h)
  }
  foreach ($c in $ek.AdditionalCertificates) { $out.Add('AK|' + $c.Thumbprint + '|' + $c.Subject) }
} catch {}
$out -join ""`n""
";
        string result = RunPowerShell(script, 9000);
        foreach (var raw in result.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0) continue;
            var p = line.Split('|');
            if (p[0] == "TPM" && p.Length >= 8)
            {
                Put(e, "TpmPresent", p[1]);
                Put(e, "TpmReady", p[2]);
                Put(e, "TpmEnabled", p[3]);
                Put(e, "TpmLocked", p[4]);
                Put(e, "ManufacturerIdTxt", p[5]);
                Put(e, "ManufacturerVersion", p[6]);
                Put(e, "ManagedAuthLevel", p[7]);
            }
            else if (p[0] == "EK" && p.Length >= 6)
            {
                Put(e, "EK Thumbprint", p[1]);
                Put(e, "EK Subject", p[2]);
                Put(e, "EK NotBefore", p[3]);
                Put(e, "EK NotAfter", p[4]);
                Put(e, "EK PublicKey SHA-256", p[5]);
            }
            else if (p[0] == "AK" && p.Length >= 3)
            {
                Put(e, "EK Ek Sertifika Thumbprint", p[1]);
                Put(e, "EK Ek Sertifika Subject", p[2]);
            }
        }
        if (e.Count == 0)
            Put(e, "(durum)", "TPM EK derin okunamadi (yönetici + TPM gerekli)");
        return e;
    }

    // ================= 10) Yüklü imzalı sürücüler =================

    public static List<Entry> CollectDrivers()
    {
        var e = new List<Entry>();
        int n = 0;
        foreach (var o in Query(@"root\cimv2", "SELECT DeviceName, DriverVersion, DriverProviderName, DeviceClass, InfName FROM Win32_PnPSignedDriver WHERE DriverVersion IS NOT NULL"))
        {
            n++;
            string name = S(o, "DeviceName");
            if (string.IsNullOrWhiteSpace(name)) name = "Aygit " + n;
            string val = $"Ver={S(o, "DriverVersion")}  Provider={S(o, "DriverProviderName")}  Class={S(o, "DeviceClass")}  Inf={S(o, "InfName")}";
            Put(e, "Driver " + name + " #" + n, val);
        }
        Put(e, "(toplam)", n + " imzali surucu");
        return e;
    }
}
