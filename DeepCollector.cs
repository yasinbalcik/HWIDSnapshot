using System.Management;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;

namespace HwIdSnapshot;

/// <summary>
/// Derin kimlik toplayıcı: MachineSID (LSA), TPM 2.0 (WMI + TBS),
/// RAM modülleri, monitörler, PnP/denetleyici kimlikleri.
/// Tümü SALT-OKUNUR.
/// </summary>
public static class DeepCollector
{
    // ---------------- Genel WMI yardımcıları ----------------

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

    private static string U16(object? v)
    {
        try
        {
            if (v is ushort[] a)
                return new string(a.Where(c => c != 0).Select(c => (char)c).ToArray()).Trim();
            if (v is byte[] b)
                return new string(b.Where(c => c != 0).Select(c => (char)c).ToArray()).Trim();
        }
        catch { }
        return "";
    }

    private static void Put(List<Entry> list, string key, string? value, bool allowEmpty = false)
    {
        if (!allowEmpty && string.IsNullOrWhiteSpace(value)) return;
        list.Add(new Entry { Key = key, Value = (value ?? "").Trim() });
    }

    // ---------------- 1) Machine SID (LSA) ----------------

    [StructLayout(LayoutKind.Sequential)]
    private struct LSA_UNICODE_STRING
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LSA_OBJECT_ATTRIBUTES
    {
        public int Length;
        public IntPtr RootDirectory;
        public IntPtr ObjectName;
        public int Attributes;
        public IntPtr SecurityDescriptor;
        public IntPtr SecurityQualityOfService;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct POLICY_ACCOUNT_DOMAIN_INFO
    {
        public LSA_UNICODE_STRING DomainName;
        public IntPtr DomainSid;
    }

    private const int POLICY_VIEW_LOCAL_INFORMATION = 0x00000001;
    private const int POLICY_ACCOUNT_DOMAIN_INFORMATION = 5;

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint LsaOpenPolicy(ref LSA_UNICODE_STRING SystemName, ref LSA_OBJECT_ATTRIBUTES ObjectAttributes,
        int DesiredAccess, out IntPtr PolicyHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint LsaQueryInformationPolicy(IntPtr PolicyHandle, int InformationClass, out IntPtr Buffer);

    [DllImport("advapi32.dll")]
    private static extern uint LsaClose(IntPtr ObjectHandle);

    [DllImport("advapi32.dll")]
    private static extern uint LsaFreeMemory(IntPtr Buffer);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool ConvertSidToStringSid(IntPtr sid, out IntPtr stringSid);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr hMem);

    public static List<Entry> CollectMachineSid()
    {
        var e = new List<Entry>();
        IntPtr policyHandle = IntPtr.Zero;
        IntPtr infoBuffer = IntPtr.Zero;
        try
        {
            var attrs = new LSA_OBJECT_ATTRIBUTES();
            attrs.Length = Marshal.SizeOf(attrs);
            var systemName = new LSA_UNICODE_STRING();

            uint status = LsaOpenPolicy(ref systemName, ref attrs, POLICY_VIEW_LOCAL_INFORMATION, out policyHandle);
            if (status != 0) throw new Exception($"LsaOpenPolicy 0x{status:X}");

            status = LsaQueryInformationPolicy(policyHandle, POLICY_ACCOUNT_DOMAIN_INFORMATION, out infoBuffer);
            if (status != 0) throw new Exception($"LsaQueryInformationPolicy 0x{status:X}");

            var info = Marshal.PtrToStructure<POLICY_ACCOUNT_DOMAIN_INFO>(infoBuffer);
            if (info.DomainSid != IntPtr.Zero && ConvertSidToStringSid(info.DomainSid, out var sidPtr))
            {
                try
                {
                    string sid = Marshal.PtrToStringUni(sidPtr) ?? "";
                    Put(e, "Machine SID", sid);
                    Put(e, "Machine SID (Domain)", Marshal.PtrToStringUni(info.DomainName.Buffer) ?? "");
                }
                finally { LocalFree(sidPtr); }
            }
        }
        catch (Exception ex)
        {
            Put(e, "(durum)", "MachineSID okunamadi: " + ex.Message);
        }
        finally
        {
            if (infoBuffer != IntPtr.Zero) LsaFreeMemory(infoBuffer);
            if (policyHandle != IntPtr.Zero) LsaClose(policyHandle);
        }
        return e;
    }

    // ---------------- 2) TPM 2.0 ----------------

    [StructLayout(LayoutKind.Sequential)]
    private struct TPM_VERSION
    {
        public byte Major;
        public byte Minor;
        public byte RevMajor;
        public byte RevMinor;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TPM_DEVICE_INFO
    {
        public uint StructVersion;
        public TPM_VERSION TpmVersion;
        public int TpmInterfaceType;
        public uint TpmImpRevision;
    }

    [DllImport("tbs.dll")]
    private static extern uint Tbsi_GetDeviceInfo(uint size, ref TPM_DEVICE_INFO info);

    public static List<Entry> CollectTpm()
    {
        var e = new List<Entry>();
        string? wmiErr = null;

        // 1) WMI Win32_Tpm (yönetici değilken 5 sn bekleyip access-denied döndüğü için atlanır)
        if (Elevation.IsAdmin)
        {
            try
            {
                foreach (var o in Query(@"root\cimv2\security\microsofttpm", "SELECT * FROM Win32_Tpm"))
                {
                    Put(e, "SpecVersion", S(o, "SpecVersion"));
                    Put(e, "ManufacturerIdTxt", S(o, "ManufacturerIdTxt"));
                    Put(e, "ManufacturerId", S(o, "ManufacturerId"));
                    Put(e, "ManufacturerVersion", S(o, "ManufacturerVersion"));
                    Put(e, "ManufacturerVersionInfo", S(o, "ManufacturerVersionInfo"));
                    Put(e, "PhysicalPresenceVersionInfo", S(o, "PhysicalPresenceVersionInfo"));
                    Put(e, "IsEnabled", S(o, "IsEnabled_InitialValue"));
                    Put(e, "IsActivated", S(o, "IsActivated_InitialValue"));
                    Put(e, "IsOwned", S(o, "IsOwned_InitialValue"));
                }
            }
            catch (Exception ex)
            {
                wmiErr = ex.Message;
            }
        }

        // 2) Registry fallback (yönetici olmadan da okunur)
        ReadTpmRegistry(e);

        // 3) TBS ile TPM sürümü / arayüz tipi
        try
        {
            var info = new TPM_DEVICE_INFO { StructVersion = 1 };
            uint rc = Tbsi_GetDeviceInfo((uint)Marshal.SizeOf<TPM_DEVICE_INFO>(), ref info);
            if (rc == 0)
            {
                Put(e, "TPM Surumu (TBS)", $"{info.TpmVersion.Major}.{info.TpmVersion.Minor}.{info.TpmVersion.RevMajor}.{info.TpmVersion.RevMinor}");
                Put(e, "Arayuz Tipi (TBS)", IfaceName(info.TpmInterfaceType));
                Put(e, "ImpRevision (TBS)", "0x" + info.TpmImpRevision.ToString("X"));
            }
        }
        catch { }

        if (e.Count == 0)
            Put(e, "(durum)", "TPM bulunamadi veya erisilemedi" + (wmiErr is null ? "" : " (" + wmiErr + ")"));

        return e;
    }

    private static string IfaceName(int t) => t switch
    {
        1 => "TPM 1.2 (HW)",
        2 => "TrustZone",
        3 => "Discrete / Firmware TPM",
        4 => "Emulator",
        5 => "SPB",
        _ => "Bilinmiyor (" + t + ")"
    };

    /// <summary>Yönetici gerektirmeyen registry tabanlı TPM bilgileri.</summary>
    private static void ReadTpmRegistry(List<Entry> e)
    {
        try
        {
            using var k = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64)
                .OpenSubKey(@"SYSTEM\CurrentControlSet\Services\TPM\WMI");
            if (k is null) return;

            Put(e, "FirmwareVersion (Registry)", (k.GetValue("TaskFirmwareVersion") ?? k.GetValue("FirmwareVersionAtLastProvision"))?.ToString());
            Put(e, "ManufacturerId (Registry)", DecodeManufacturer(k.GetValue("TaskManufacturerId")));
            Put(e, "TpmBackedDeviceID", k.GetValue("TpmBackedDeviceID")?.ToString());
            Put(e, "ReadyForStorage", k.GetValue("TaskReadyForStorage")?.ToString());
            Put(e, "ReadyForAttestation", k.GetValue("TaskReadyForAttestation")?.ToString());
            Put(e, "OSBuild (Registry)", k.GetValue("TaskOsBuildNumber")?.ToString());
        }
        catch { }

        try
        {
            using var tpm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64)
                .OpenSubKey(@"SYSTEM\CurrentControlSet\Services\TPM");
            if (tpm?.GetValue("Owners") is string[] owners)
                Put(e, "Owner Sayisi", owners.Length.ToString());
        }
        catch { }
    }

    private static string DecodeManufacturer(object? raw)
    {
        try
        {
            if (raw is null) return "";
            uint v = Convert.ToUInt32(raw);
            var bytes = new[]
            {
                (byte)((v >> 24) & 0xFF), (byte)((v >> 16) & 0xFF),
                (byte)((v >> 8) & 0xFF), (byte)(v & 0xFF)
            };
            string txt = new string(bytes.Where(b => b >= 0x20 && b < 0x7F).Select(b => (char)b).ToArray()).Trim();
            return string.IsNullOrWhiteSpace(txt) ? $"0x{v:X8}" : $"{txt} (0x{v:X8})";
        }
        catch { return ""; }
    }

    // ---------------- 3) RAM modülleri ----------------

    public static List<Entry> CollectRamModules()
    {
        var e = new List<Entry>();
        int idx = 0;
        foreach (var o in Query(@"root\cimv2", "SELECT * FROM Win32_PhysicalMemory"))
        {
            idx++;
            string loc = S(o, "DeviceLocator");
            string bank = S(o, "BankLabel");
            string label = $"Modul {idx}" + (string.IsNullOrWhiteSpace(loc) ? "" : $" [{loc}]");
            if (!string.IsNullOrWhiteSpace(bank)) label += $" ({bank})";

            Put(e, label + " Serial", S(o, "SerialNumber"), true);
            Put(e, label + " PartNumber", S(o, "PartNumber"), true);
            Put(e, label + " Manufacturer", S(o, "Manufacturer"), true);
            Put(e, label + " Kapasite", FormatBytes(S(o, "Capacity")), true);
            Put(e, label + " Speed", S(o, "Speed") + " MHz", true);
            Put(e, label + " ConfiguredClock", S(o, "ConfiguredClockSpeed") + " MHz", true);
            Put(e, label + " FormFactor", S(o, "FormFactor"), true);
            Put(e, label + " MemoryType", S(o, "SMBIOSMemoryType"), true);
        }
        return e;
    }

    private static string FormatBytes(string? s)
    {
        if (ulong.TryParse(s, out var b) && b > 0)
            return (b / 1024.0 / 1024.0 / 1024.0).ToString("0.#") + " GB";
        return "";
    }

    // ---------------- 4) Monitörler ----------------

    public static List<Entry> CollectMonitors()
    {
        var e = new List<Entry>();
        int idx = 0;
        foreach (var o in Query(@"root\wmi", "SELECT * FROM WmiMonitorID"))
        {
            idx++;
            string man = U16(o["ManufacturerName"]);
            string name = U16(o["UserFriendlyName"]);
            string serial = U16(o["SerialNumberID"]);
            string product = U16(o["ProductCodeID"]);

            string label = !string.IsNullOrWhiteSpace(name) ? name : (!string.IsNullOrWhiteSpace(man) ? man + " Monitor" : $"Monitor {idx}");
            Put(e, label + " Serial", serial, true);
            Put(e, label + " Manufacturer", man, true);
            Put(e, label + " ProductCode", product, true);
            Put(e, label + " Yil/Hafta", $"{S(o, "YearOfManufacture")}/{S(o, "WeekOfManufacture")}", true);
            Put(e, label + " Instance", S(o, "InstanceName"), true);
        }
        return e;
    }

    // ---------------- 5) WMI sistem ürünü / BIOS / işlemci kimliği ----------------

    public static List<Entry> CollectWmiIdentity()
    {
        var e = new List<Entry>();

        try
        {
            foreach (var o in Query(@"root\cimv2", "SELECT * FROM Win32_ComputerSystemProduct"))
            {
                Put(e, "CSProduct UUID", S(o, "UUID"));
                Put(e, "CSProduct Vendor", S(o, "Vendor"));
                Put(e, "CSProduct Name", S(o, "Name"));
                Put(e, "CSProduct Version", S(o, "Version"));
                Put(e, "CSProduct IdentifyingNumber", S(o, "IdentifyingNumber"));
                Put(e, "CSProduct SKU", S(o, "SKUNumber"));
            }
        }
        catch { }

        try
        {
            foreach (var o in Query(@"root\cimv2", "SELECT * FROM Win32_BIOS"))
            {
                Put(e, "BIOS Serial", S(o, "SerialNumber"));
                Put(e, "BIOS SMBIOSBIOSVersion", S(o, "SMBIOSBIOSVersion"));
                Put(e, "BIOS ReleaseDate", S(o, "ReleaseDate"));
                Put(e, "BIOS Manufacturer", S(o, "Manufacturer"));
            }
        }
        catch { }

        try
        {
            foreach (var o in Query(@"root\cimv2", "SELECT * FROM Win32_ComputerSystem"))
            {
                Put(e, "CS Name", S(o, "Name"));
                Put(e, "CS Manufacturer", S(o, "Manufacturer"));
                Put(e, "CS Model", S(o, "Model"));
                Put(e, "CS Domain", S(o, "Domain"));
                Put(e, "CS Workgroup", S(o, "Workgroup"));
                Put(e, "CS SystemType", S(o, "SystemType"));
                Put(e, "CS TotalPhysicalMemory", FormatBytes(S(o, "TotalPhysicalMemory")), true);
                Put(e, "CS SystemFamily", S(o, "SystemFamily"));
                Put(e, "CS SystemSKUNumber", S(o, "SystemSKUNumber"));
            }
        }
        catch { }

        try
        {
            foreach (var o in Query(@"root\cimv2", "SELECT * FROM Win32_BaseBoard"))
            {
                Put(e, "BaseBoard Serial (WMI)", S(o, "SerialNumber"));
                Put(e, "BaseBoard Product (WMI)", S(o, "Product"));
                Put(e, "BaseBoard Manufacturer (WMI)", S(o, "Manufacturer"));
            }
        }
        catch { }

        try
        {
            foreach (var o in Query(@"root\cimv2", "SELECT * FROM Win32_Processor"))
            {
                Put(e, "CPU ProcessorId", S(o, "ProcessorId"));
                Put(e, "CPU SerialNumber", S(o, "SerialNumber"));
                Put(e, "CPU Name (WMI)", S(o, "Name"));
                Put(e, "CPU DeviceID", S(o, "DeviceID"));
            }
        }
        catch { }

        return e;
    }

    // ---------------- 6) Disk denetleyici / PnP kimlikleri (WMI) ----------------

    public static List<Entry> CollectDiskPnp()
    {
        var e = new List<Entry>();
        int idx = 0;
        foreach (var o in Query(@"root\cimv2", "SELECT * FROM Win32_DiskDrive"))
        {
            idx++;
            string label = $"Drive {idx}";
            Put(e, label + " Model (WMI)", S(o, "Model"));
            Put(e, label + " SerialNumber (WMI)", S(o, "SerialNumber"));
            Put(e, label + " FirmwareRevision", S(o, "FirmwareRevision"));
            Put(e, label + " DeviceID", S(o, "DeviceID"));
            Put(e, label + " PNPDeviceID", S(o, "PNPDeviceID"));
            Put(e, label + " InterfaceType", S(o, "InterfaceType"));
            Put(e, label + " Size", FormatBytes(S(o, "Size")), true);
        }

        foreach (var o in Query(@"root\cimv2", "SELECT * FROM Win32_NetworkAdapter WHERE MACAddress IS NOT NULL"))
        {
            string mac = S(o, "MACAddress");
            string name = S(o, "Name");
            Put(e, $"NIC {mac}", $"{name}   PNP={S(o, "PNPDeviceID")}");
        }

        foreach (var o in Query(@"root\cimv2", "SELECT * FROM Win32_Volume WHERE DriveLetter IS NOT NULL"))
        {
            string dl = S(o, "DriveLetter");
            Put(e, $"Volume {dl} GUID", S(o, "DeviceID"));
            Put(e, $"Volume {dl} Serial (WMI)", S(o, "SerialNumber"));
            Put(e, $"Volume {dl} Label (WMI)", S(o, "Label"));
        }
        return e;
    }
}
