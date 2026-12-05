using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace HwIdSnapshot;

/// <summary>
/// Yalnızca OKUYAN donanım kimliği toplayıcı.
/// Hiçbir değeri değiştirmez, sadece sistemden mevcut kimlikleri toplar.
/// </summary>
public static class HwidCollector
{
    public static Dictionary<string, double> LastTimings { get; } = new();

    public static Snapshot Capture()
    {
        LastTimings.Clear();
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        var snap = new Snapshot
        {
            Schema = 2,
            AppVersion = typeof(Snapshot).Assembly.GetName().Version?.ToString(3) ?? "",
            Elevated = new System.Security.Principal.WindowsPrincipal(identity).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator),
            TakenAt = DateTime.Now,
            Host = Environment.MachineName
        };

        SafeAdd(snap, "Sistem", CollectSystem);
        SafeAdd(snap, "SMBIOS (Ham Tablo)", CollectSmbios);
        SafeAdd(snap, "BIOS / Anakart (Registry)", CollectRegistryBios);
        SafeAdd(snap, "Islemci (CPU)", CollectCpu);
        SafeAdd(snap, "GPU", CollectGpu);
        SafeAdd(snap, "Diskler (Fiziksel)", CollectPhysicalDisks);
        SafeAdd(snap, "Birimler (Volume)", CollectVolumes);
        SafeAdd(snap, "Ag Arayuzleri (MAC)", CollectMacs);

        // Derin kimlikler (WMI / LSA / TBS)
        SafeAdd(snap, "Machine SID", DeepCollector.CollectMachineSid);
        SafeAdd(snap, "TPM 2.0", DeepCollector.CollectTpm);
        SafeAdd(snap, "RAM Modulleri", DeepCollector.CollectRamModules);
        SafeAdd(snap, "Monitorler", DeepCollector.CollectMonitors);
        SafeAdd(snap, "WMI Sistem Kimligi", DeepCollector.CollectWmiIdentity);
        SafeAdd(snap, "Disk / NIC PnP Kimlikleri", DeepCollector.CollectDiskPnp);

        // Tier 1 + Tier 2 derin katman
        SafeAdd(snap, "SMBIOS (Tum Tipler)", DeepCollector2.CollectSmbiosFull);
        SafeAdd(snap, "ACPI Tablolari", DeepCollector2.CollectAcpi);
        SafeAdd(snap, "Storage Identify (NVMe/ATA)", DeepCollector2.CollectStorageIdentify);
        SafeAdd(snap, "Disk / Partition GUID", DeepCollector2.CollectDiskGuids);
        SafeAdd(snap, "PCI Agaci", DeepCollector2.CollectPciTree);
        SafeAdd(snap, "USB Agaci", DeepCollector2.CollectUsbTree);
        SafeAdd(snap, "Ag Derin (GUID/MAC)", DeepCollector2.CollectNetworkDeep);
        SafeAdd(snap, "Platform Kimlikleri", DeepCollector2.CollectPlatformIds);
        SafeAdd(snap, "UEFI / Secure Boot", DeepCollector2.CollectUefi);
        SafeAdd(snap, "TPM EK", DeepCollector2.CollectTpmEk);
        SafeAdd(snap, "CPU Derin", DeepCollector2.CollectCpuDeep);
        SafeAdd(snap, "Monitor EDID", DeepCollector2.CollectEdid);
        SafeAdd(snap, "MountedDevices", DeepCollector2.CollectMountedDevices);

        // Batch 3
        SafeAdd(snap, "Storage Derin (WWN/NS/SMART)", DeepCollector3.CollectStorageDeep);
        SafeAdd(snap, "Registry Enum Agaci", DeepCollector3.CollectEnumTree);
        SafeAdd(snap, "PnP HardwareID", DeepCollector3.CollectPnpHardwareIds);
        SafeAdd(snap, "Ag Ek (DHCP/IPv6/Spoof)", DeepCollector3.CollectNetworkExtra);
        SafeAdd(snap, "GPU Derin", DeepCollector3.CollectGpuDeep);
        SafeAdd(snap, "Pil / Yazici / HID", DeepCollector3.CollectBatteryPeripherals);
        SafeAdd(snap, "Boot / UEFI Ek", DeepCollector3.CollectBootUefi);
        SafeAdd(snap, "Lisans / Hesap Kimligi", DeepCollector3.CollectLicenseAccount);
        SafeAdd(snap, "TPM Ek Derin", DeepCollector3.CollectTpmExtra);
        SafeAdd(snap, "TPM PCR", PcrCollector.Collect);
        SafeAdd(snap, Inventory.Drivers, Inventory.SignedDrivers);
        SafeAdd(snap, Inventory.Devices, Inventory.Presence);
        SafeAdd(snap, Inventory.Displays, Inventory.ScreenLayout);
        SafeAdd(snap, Inventory.Software, Inventory.Programs);

        return snap;
    }

    private static void SafeAdd(Snapshot snap, string sectionName, Func<List<Entry>> collector)
    {
        var entries = new List<Entry>();
        var sw = System.Diagnostics.Stopwatch.StartNew();
        string? failure = null;
        try
        {
            entries = collector();
        }
        catch (Exception ex)
        {
            failure = ex is UnauthorizedAccessException or System.ComponentModel.Win32Exception { NativeErrorCode: 5 }
                or System.Management.ManagementException { ErrorCode: System.Management.ManagementStatus.AccessDenied }
                ? "Erişim reddedildi" : "Hata";
            entries.Add(new Entry { Key = "(hata)", Value = ex.GetType().Name + ": " + ex.Message });
        }
        sw.Stop();
        LastTimings[sectionName] = sw.Elapsed.TotalMilliseconds;

        var note = entries.FirstOrDefault(e => e.Key == "(durum)");
        string status = failure ?? (note is null ? (entries.Count == 0 ? "Veri dönmedi" : "Veri döndü")
            : note.Value.Contains("yonetici gerekli",StringComparison.OrdinalIgnoreCase) ? "Yönetici gerekli" : "Toplayıcı notu");
        snap.Scans[sectionName] = new(status, entries.Count, sw.ElapsedMilliseconds);
        if (entries.Count > 0)
            snap.Sections.Add(new Section { Name = sectionName, Entries = entries });
    }

    private static void Put(List<Entry> list, string key, string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return;
        list.Add(new Entry { Key = key, Value = value.Trim() });
    }

    // ---------------- Registry yardımcıları ----------------

    private static RegistryKey? OpenHklm(string subKey)
    {
        try { return RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(subKey); }
        catch { return null; }
    }

    private static string? RegStr(RegistryKey? root, string name)
    {
        try { return root?.GetValue(name)?.ToString(); }
        catch { return null; }
    }

    // ---------------- 1) Sistem ----------------

    private static List<Entry> CollectSystem()
    {
        var e = new List<Entry>();
        Put(e, "Bilgisayar Adi", Environment.MachineName);
        Put(e, "Kullanici", Environment.UserName);
        Put(e, "OS", RuntimeInformation.OSDescription);
        Put(e, "Mimari", RuntimeInformation.OSArchitecture.ToString());

        Put(e, "Saat dilimi", TimeZoneInfo.Local.Id);
        Put(e, "Kullanıcı bölgesi", System.Globalization.CultureInfo.CurrentCulture.Name);
        Put(e, "Arayüz dili", System.Globalization.CultureInfo.CurrentUICulture.Name);

        using var cv = OpenHklm(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        Put(e, "Windows Surumu", RegStr(cv, "ProductName"));
        Put(e, "EditionID", RegStr(cv, "EditionID"));
        Put(e, "DisplayVersion", RegStr(cv, "DisplayVersion"));
        string build = RegStr(cv, "CurrentBuild") ?? "";
        string ubr = RegStr(cv, "UBR") ?? "";
        Put(e, "Build", string.IsNullOrEmpty(ubr) ? build : $"{build}.{ubr}");
        Put(e, "ProductId", RegStr(cv, "ProductId"));
        if (long.TryParse(RegStr(cv, "InstallDate"), out var unix))
            Put(e, "Kurulum Tarihi", DateTimeOffset.FromUnixTimeSeconds(unix).LocalDateTime.ToString("dd.MM.yyyy HH:mm:ss"));

        using var crypto = OpenHklm(@"SOFTWARE\Microsoft\Cryptography");
        Put(e, "MachineGuid", RegStr(crypto, "MachineGuid"));

        using var sb = OpenHklm(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State");
        var sbVal = sb?.GetValue("UEFISecureBootEnabled");
        Put(e, "Secure Boot", sbVal switch
        {
            null => "Bilinmiyor / Legacy",
            int i => i != 0 ? "Acik (1)" : "Kapali (0)",
            _ => sbVal.ToString()
        });

        bool tpmService = OpenHklm(@"SYSTEM\CurrentControlSet\Services\TPM") != null;
        Put(e, "TPM Servisi", tpmService ? "Var" : "Yok");

        return e;
    }

    // ---------------- 2) SMBIOS ham tablo ----------------

    private static List<Entry> CollectSmbios()
    {
        var e = new List<Entry>();
        byte[]? table = GetRawSmbiosTable();
        if (table is null)
        {
            Put(e, "(durum)", "SMBIOS ham tablosu okunamadi");
            return e;
        }

        int offset = 8; // RSMB basligi: [sig DWORD][length DWORD]
        int length = BitConverter.ToInt32(table, 4);
        int end = Math.Min(table.Length, offset + length);
        int p = offset;

        var memSerials = new List<string>();

        while (p + 4 <= end)
        {
            byte type = table[p];
            byte len = table[p + 1];
            if (len < 4) break;

            int formattedEnd = p + len;
            if (formattedEnd > end) break;

            // String havuzunu çöz (çift-null'a kadar)
            var strings = new List<string>();
            int strEnd = formattedEnd;
            while (strEnd + 1 < end && !(table[strEnd] == 0 && table[strEnd + 1] == 0))
                strEnd++;
            int cur = formattedEnd;
            while (cur < strEnd)
            {
                int z = cur;
                while (z < strEnd && table[z] != 0) z++;
                if (z > cur) strings.Add(Encoding.ASCII.GetString(table, cur, z - cur).Trim());
                cur = z + 1;
            }
            int nextOffset = Math.Min(end, strEnd + 2);

            string G(int idx) => idx >= 1 && idx <= strings.Count ? strings[idx - 1] : "";

            switch (type)
            {
                case 0: // BIOS
                    Put(e, "BIOS Vendor", G(table[p + 0x04]));
                    Put(e, "BIOS Version", G(table[p + 0x05]));
                    Put(e, "BIOS Release Date", G(table[p + 0x08]));
                    break;

                case 1: // System
                    Put(e, "System Manufacturer", G(table[p + 0x04]));
                    Put(e, "System Product Name", G(table[p + 0x05]));
                    Put(e, "System Version", G(table[p + 0x06]));
                    Put(e, "System Serial", G(table[p + 0x07]));
                    if (formattedEnd - p >= 0x18)
                    {
                        var uuid = new byte[16];
                        Array.Copy(table, p + 0x08, uuid, 0, 16);
                        Put(e, "System UUID", FormatUuid(uuid));
                    }
                    if (formattedEnd - p >= 0x1B)
                    {
                        Put(e, "System SKU", G(table[p + 0x19]));
                        Put(e, "System Family", G(table[p + 0x1A]));
                    }
                    break;

                case 2: // Baseboard
                    Put(e, "Baseboard Manufacturer", G(table[p + 0x04]));
                    Put(e, "Baseboard Product", G(table[p + 0x05]));
                    Put(e, "Baseboard Version", G(table[p + 0x06]));
                    Put(e, "Baseboard Serial", G(table[p + 0x07]));
                    Put(e, "Baseboard Asset Tag", G(table[p + 0x08]));
                    break;

                case 3: // Chassis
                    Put(e, "Chassis Manufacturer", G(table[p + 0x04]));
                    Put(e, "Chassis Serial", G(table[p + 0x07]));
                    break;

                case 4: // Processor
                    Put(e, "Processor Version", G(table[p + 0x07]));
                    if (formattedEnd - p >= 0x11)
                        Put(e, "Processor Serial", G(table[p + 0x10]));
                    break;

                case 17: // Memory Device
                    if (formattedEnd - p >= 0x19)
                    {
                        string loc = G(table[p + 0x10]);
                        string man = G(table[p + 0x17]);
                        string ser = G(table[p + 0x18]);
                        if (!string.IsNullOrWhiteSpace(ser))
                            memSerials.Add($"{(string.IsNullOrWhiteSpace(loc) ? "Bellek" : loc)}: {ser}{(string.IsNullOrWhiteSpace(man) ? "" : " (" + man + ")")}");
                    }
                    break;
            }

            if (nextOffset <= p) break; // ilerleme yok -> sonsuz döngüyü engelle
            p = nextOffset;
        }

        foreach (var m in memSerials.Distinct())
            Put(e, "Memory Serial", m);

        return e;
    }

    private static string FormatUuid(byte[] u)
    {
        bool allZero = u.All(b => b == 0x00);
        bool allFf = u.All(b => b == 0xFF);
        if (allZero) return "(Yok - sifir)";
        if (allFf) return "(Yok - FF)";

        // SMBIOS ilk 3 alanda little-endian saklar (Microsoft UUID konvansiyonu).
        return $"{u[3]:X2}{u[2]:X2}{u[1]:X2}{u[0]:X2}-" +
               $"{u[5]:X2}{u[4]:X2}-" +
               $"{u[7]:X2}{u[6]:X2}-" +
               $"{u[8]:X2}{u[9]:X2}-" +
               $"{u[10]:X2}{u[11]:X2}{u[12]:X2}{u[13]:X2}{u[14]:X2}{u[15]:X2}";
    }

    private const uint RSMB = 0x52534D42; // 'R','S','M','B'

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetSystemFirmwareTable(uint FirmwareTableProviderSignature, uint FirmwareTableID, IntPtr pFirmwareTableBuffer, uint BufferSize);

    private static byte[]? GetRawSmbiosTable()
    {
        uint size = GetSystemFirmwareTable(RSMB, 0, IntPtr.Zero, 0);
        if (size == 0) return null;

        IntPtr buf = Marshal.AllocHGlobal((int)size);
        try
        {
            uint got = GetSystemFirmwareTable(RSMB, 0, buf, size);
            if (got == 0) return null;
            var data = new byte[got];
            Marshal.Copy(buf, data, 0, (int)got);
            return data;
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    // ---------------- 3) Registry üzerinden BIOS / Anakart ----------------

    private static List<Entry> CollectRegistryBios()
    {
        var e = new List<Entry>();
        using var bios = OpenHklm(@"HARDWARE\DESCRIPTION\System\BIOS");
        if (bios is null) return e;

        foreach (var name in new[]
        {
            "SystemManufacturer", "SystemProductName", "SystemVersion", "SystemSerialNumber", "SystemSKU",
            "BaseBoardManufacturer", "BaseBoardProduct", "BaseBoardVersion", "BaseBoardSerialNumber",
            "BIOSVendor", "BIOSVersion", "BIOSReleaseDate"
        })
        {
            Put(e, name, RegStr(bios, name));
        }
        return e;
    }

    // ---------------- 4) CPU ----------------

    private static List<Entry> CollectCpu()
    {
        var e = new List<Entry>();
        using var cpu = OpenHklm(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0");
        if (cpu is null) return e;

        Put(e, "ProcessorNameString", RegStr(cpu, "ProcessorNameString"));
        Put(e, "VendorIdentifier", RegStr(cpu, "VendorIdentifier"));
        Put(e, "Identifier", RegStr(cpu, "Identifier"));
        Put(e, "~MHz", RegStr(cpu, "~MHz"));
        return e;
    }

    // ---------------- 5) GPU ----------------

    private static List<Entry> CollectGpu()
    {
        var e = new List<Entry>();
        using var cls = OpenHklm(@"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}");
        if (cls is null) return e;

        foreach (var sub in cls.GetSubKeyNames())
        {
            if (!sub.All(char.IsDigit)) continue;
            using var k = cls.OpenSubKey(sub);
            var desc = RegStr(k, "DriverDesc");
            if (!string.IsNullOrWhiteSpace(desc))
                Put(e, "Adapter " + sub, desc);
        }
        return e;
    }

    // ---------------- 6) Fiziksel diskler (seri no) ----------------

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFile(string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle hDevice, uint dwIoControlCode, IntPtr lpInBuffer,
        uint nInBufferSize, IntPtr lpOutBuffer, uint nOutBufferSize, out uint lpBytesReturned, IntPtr lpOverlapped);

    private const uint IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400;
    private const uint FileShareRead = 0x1, FileShareWrite = 0x2, OpenExisting = 3;

    private static List<Entry> CollectPhysicalDisks()
    {
        var e = new List<Entry>();
        for (int i = 0; i < 16; i++)
        {
            string path = $@"\\.\PhysicalDrive{i}";
            using var handle = CreateFile(path, 0, FileShareRead | FileShareWrite, IntPtr.Zero, OpenExisting, 0, IntPtr.Zero);
            if (handle.IsInvalid) continue;

            var info = QueryStorageDescriptor(handle);
            if (info is null) continue;

            var (model, serial, vendor, rev) = info.Value;
            string label = $"Disk {i}";
            if (!string.IsNullOrWhiteSpace(model)) Put(e, label + " Model", model);
            if (!string.IsNullOrWhiteSpace(serial)) Put(e, label + " Serial", serial);
            if (!string.IsNullOrWhiteSpace(vendor)) Put(e, label + " Vendor", vendor);
            if (!string.IsNullOrWhiteSpace(rev)) Put(e, label + " Revision", rev);
        }
        return e;
    }

    private static (string Model, string Serial, string Vendor, string Rev)? QueryStorageDescriptor(SafeFileHandle handle)
    {
        const int outSize = 1024;
        IntPtr inBuf = Marshal.AllocHGlobal(12);
        IntPtr outBuf = Marshal.AllocHGlobal(outSize);
        try
        {
            for (int b = 0; b < 12; b++) Marshal.WriteByte(inBuf, b, 0); // PropertyId=0, QueryType=0

            if (!DeviceIoControl(handle, IOCTL_STORAGE_QUERY_PROPERTY, inBuf, 12, outBuf, outSize, out _, IntPtr.Zero))
                return null;

            byte[] data = new byte[outSize];
            Marshal.Copy(outBuf, data, 0, outSize);

            uint ReadOffset(int at) => BitConverter.ToUInt32(data, at);
            string ReadString(uint off)
            {
                if (off == 0 || off >= data.Length) return "";
                int end = (int)off;
                while (end < data.Length && data[end] != 0) end++;
                return Encoding.ASCII.GetString(data, (int)off, end - (int)off).Trim();
            }

            string vendor = ReadString(ReadOffset(0x0C));
            string model = ReadString(ReadOffset(0x10));
            string rev = ReadString(ReadOffset(0x14));
            string serial = ReadString(ReadOffset(0x18));
            if (string.IsNullOrWhiteSpace(model) && string.IsNullOrWhiteSpace(serial)) return null;
            return (model, serial, vendor, rev);
        }
        finally
        {
            Marshal.FreeHGlobal(inBuf);
            Marshal.FreeHGlobal(outBuf);
        }
    }

    // ---------------- 7) Volume seri numaraları ----------------

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool GetVolumeInformation(string lpRootPathName, StringBuilder lpVolumeNameBuffer,
        int nVolumeNameSize, out uint lpVolumeSerialNumber, out uint lpMaximumComponentLength,
        out uint lpFileSystemFlags, StringBuilder lpFileSystemNameBuffer, int nFileSystemNameSize);

    private static List<Entry> CollectVolumes()
    {
        var e = new List<Entry>();
        foreach (var drive in DriveInfo.GetDrives())
        {
            if (!drive.IsReady || drive.DriveType != DriveType.Fixed) continue;

            string root = drive.Name;
            var volName = new StringBuilder(261);
            var fsName = new StringBuilder(261);
            if (GetVolumeInformation(root, volName, volName.Capacity, out uint serial, out _, out _, fsName, fsName.Capacity))
            {
                Put(e, root + " Volume Serial", serial.ToString("X8"));
                if (volName.Length > 0) Put(e, root + " Label", volName.ToString());
                if (fsName.Length > 0) Put(e, root + " Filesystem", fsName.ToString());
                Put(e, root + " Tip", drive.DriveFormat);
                try
                {
                    Put(e, root + " Kapasite (bayt)", drive.TotalSize.ToString(System.Globalization.CultureInfo.InvariantCulture));
                }
                catch (IOException) { /* Birim tarama sırasında ayrılabilir. */ }
                catch (UnauthorizedAccessException) { /* Diğer birim alanlarını koru. */ }
            }
        }
        return e;
    }

    // ---------------- 8) MAC adresleri ----------------

    private static List<Entry> CollectMacs()
    {
        var e = new List<Entry>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.NetworkInterfaceType is not (NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211))
                continue;

            var bytes = nic.GetPhysicalAddress().GetAddressBytes();
            if (bytes.Length == 0) continue;

            string mac = string.Join("-", bytes.Select(b => b.ToString("X2")));
            string type = nic.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 ? "WiFi" : "Ethernet";
            Put(e, $"{type}: {nic.Name}", $"{mac}   [{nic.Description}]");
        }
        return e;
    }
}
