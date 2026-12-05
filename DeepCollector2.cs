using System.Diagnostics;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace HwIdSnapshot;

/// <summary>
/// Ä°kinci derin toplayÄ±cÄ± katmanÄ±: firmware/ACPI, NVMe/ATA identify,
/// disk/partition GUID, PCI/USB aÄŸacÄ±, UEFI/Secure Boot, TPM EK, EDID,
/// registry platform kimlikleri, CPU derin. Hepsi SALT-OKUNUR.
/// </summary>
public static class DeepCollector2
{
    // ================= ortak yardÄ±mcÄ±lar =================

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
            return v?.ToString();
        }
        catch { return null; }
    }

    private static void Put(List<Entry> list, string key, string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return;
        list.Add(new Entry { Key = key, Value = value.Trim() });
    }

    private static string Hash(byte[] data)
    {
        return Convert.ToHexString(SHA256.HashData(data));
    }

    private static string HashShort(byte[] data)
    {
        return Convert.ToHexString(SHA256.HashData(data)).Substring(0, 32);
    }

    private static bool IsPrintable(string s)
    {
        int printable = 0;
        foreach (char c in s)
        {
            if (c >= 0x20 && c <= 0x7E) printable++;
            else if (c != '\0' && c != ' ') return false;
        }
        return printable >= 4;
    }

    private static string BytesToHex(byte[] b, int max = int.MaxValue)
    {
        int n = Math.Min(b.Length, max);
        return Convert.ToHexString(b, 0, n);
    }

    // ================= 1) Tam SMBIOS dÃ¶kÃ¼mÃ¼ + hash =================

    private const uint RSMB = 0x52534D42;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetSystemFirmwareTable(uint sig, uint id, IntPtr buffer, uint size);

    private static byte[]? GetRawTable(uint sig, uint id)
    {
        uint size = GetSystemFirmwareTable(sig, id, IntPtr.Zero, 0);
        if (size == 0) return null;
        IntPtr buf = Marshal.AllocHGlobal((int)size);
        try
        {
            uint got = GetSystemFirmwareTable(sig, id, buf, size);
            if (got == 0) return null;
            var data = new byte[got];
            Marshal.Copy(buf, data, 0, (int)got);
            return data;
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    private static string SmbiosTypeName(byte t) => t switch
    {
        0 => "BIOS", 1 => "System", 2 => "Baseboard", 3 => "Chassis", 4 => "Processor",
        5 => "Memory Controller", 6 => "Memory Module", 7 => "Cache", 8 => "Port Connector",
        9 => "System Slot", 10 => "Onboard Device", 11 => "OEM Strings", 12 => "Config Options",
        13 => "BIOS Language", 14 => "Group Associations", 15 => "Event Log",
        16 => "Physical Memory Array", 17 => "Memory Device", 18 => "32-bit Memory Error",
        19 => "Memory Array Mapped Address", 20 => "Memory Device Mapped Address",
        21 => "Built-in Pointing Device", 22 => "Portable Battery", 23 => "System Reset",
        24 => "Hardware Security", 25 => "System Power Controls", 26 => "Voltage Probe",
        27 => "Cooling Device", 28 => "Temperature Probe", 29 => "Electrical Current Probe",
        30 => "Out-of-Band Remote Access", 31 => "Boot Integrity Services",
        32 => "System Boot", 33 => "64-bit Memory Error", 34 => "Management Device",
        35 => "Management Device Component", 36 => "Management Device Threshold",
        37 => "Memory Channel", 38 => "IPMI Device", 39 => "System Power Supply",
        40 => "Additional Information", 41 => "Onboard Devices Extended",
        42 => "Management Controller Host Interface", 43 => "TPM Device",
        44 => "Processor Additional", 45 => "Firmware Inventory", 127 => "End Of Table",
        _ => "OEM/Other"
    };

    public static List<Entry> CollectSmbiosFull()
    {
        var e = new List<Entry>();
        byte[]? table = GetRawTable(RSMB, 0);
        if (table is null) { Put(e, "(durum)", "SMBIOS okunamadi"); return e; }

        Put(e, "SMBIOS SHA-256", Hash(table));
        Put(e, "Tablo Boyutu", table.Length + " bayt");

        int offset = 8;
        int length = BitConverter.ToInt32(table, 4);
        int end = Math.Min(table.Length, offset + length);
        int p = offset;

        while (p + 4 <= end)
        {
            byte type = table[p];
            byte len = table[p + 1];
            if (len < 4) break;
            int formattedEnd = p + len;
            if (formattedEnd > end) break;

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

            ushort handle = BitConverter.ToUInt16(table, p + 2);
            string key = $"Type {type:D2} {SmbiosTypeName(type)} #{handle}";
            string val = strings.Count > 0 ? string.Join(" | ", strings.Where(x => x.Length > 0)) : $"({len} bayt)";
            Put(e, key, val);

            int next = Math.Min(end, strEnd + 2);
            if (next <= p) break;
            p = next;
        }
        return e;
    }

    // ================= 2) ACPI tablolarÄ± =================

    private const uint ACPI = 0x41435049;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint EnumSystemFirmwareTables(uint provider, IntPtr buffer, uint size);

    public static List<Entry> CollectAcpi()
    {
        var e = new List<Entry>();
        uint size = EnumSystemFirmwareTables(ACPI, IntPtr.Zero, 0);
        if (size == 0) { Put(e, "(durum)", "ACPI tablolari okunamadi"); return e; }

        IntPtr buf = Marshal.AllocHGlobal((int)size);
        try
        {
            uint got = EnumSystemFirmwareTables(ACPI, buf, size);
            int count = (int)(got / 4);
            var ids = new uint[count];
            for (int i = 0; i < count; i++) ids[i] = (uint)Marshal.ReadInt32(buf, i * 4);

            var tableHashes = new List<byte>();
            var counts = new Dictionary<string, int>();
            var order = new List<string>();
            var summaries = new Dictionary<string, (int Len, string Hash)>();

            foreach (var id in ids)
            {
                string sig = new string(new[]
                {
                    (char)(id & 0xFF), (char)((id >> 8) & 0xFF),
                    (char)((id >> 16) & 0xFF), (char)((id >> 24) & 0xFF)
                });
                var t = GetRawTable(ACPI, id);
                if (t is null) continue;

                tableHashes.AddRange(SHA256.HashData(t));
                if (!counts.ContainsKey(sig)) { counts[sig] = 0; order.Add(sig); summaries[sig] = (t.Length, HashShort(t)); }
                counts[sig]++;

                if (sig == "MSDM")
                {
                    var key = ExtractOemKey(t);
                    if (!string.IsNullOrEmpty(key))
                        Put(e, "ACPI MSDM (OEM Key)", key);
                }
            }

            foreach (var sig in order)
            {
                var sm = summaries[sig];
                string suffix = counts[sig] > 1 ? $" (x{counts[sig]})" : "";
                Put(e, "ACPI " + sig + suffix, $"{sm.Len} bayt  SHA256={sm.Hash}");
            }

            if (tableHashes.Count > 0)
                Put(e, "ACPI Set Hash", Hash(tableHashes.ToArray()));
        }
        finally { Marshal.FreeHGlobal(buf); }
        return e;
    }

    private static string ExtractOemKey(byte[] t)
    {
        string ascii = Encoding.ASCII.GetString(t);
        var m = System.Text.RegularExpressions.Regex.Match(ascii, "[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}");
        return m.Success ? m.Value : "";
    }

    // ================= 3) Storage: NVMe / ATA Identify =================

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle h, uint code, IntPtr inBuf, uint inSize,
        IntPtr outBuf, uint outSize, out uint ret, IntPtr overlapped);

    private const uint IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400;
    private const uint IOCTL_ATA_PASS_THROUGH = 0x0004D02C;

    private static SafeFileHandle OpenDrive(int i, uint access = 0)
    {
        return CreateFile($@"\\.\PhysicalDrive{i}", access, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
    }

    public static List<Entry> CollectStorageIdentify()
    {
        var e = new List<Entry>();
        for (int i = 0; i < 16; i++)
        {
            using var h = OpenDrive(i);
            if (h.IsInvalid) continue;

            bool any = false;
            var nvme = IdentifyNvme(h);
            if (nvme is not null)
            {
                any = true;
                if (!string.IsNullOrWhiteSpace(nvme.Value.Serial)) Put(e, $"Disk{i} NVMe Serial", nvme.Value.Serial);
                if (!string.IsNullOrWhiteSpace(nvme.Value.Model)) Put(e, $"Disk{i} NVMe Model", nvme.Value.Model);
                if (!string.IsNullOrWhiteSpace(nvme.Value.Firmware)) Put(e, $"Disk{i} NVMe Firmware", nvme.Value.Firmware);
                if (!string.IsNullOrWhiteSpace(nvme.Value.Ieee)) Put(e, $"Disk{i} NVMe IEEE OUI", nvme.Value.Ieee);
                if (nvme.Value.Vid > 0) Put(e, $"Disk{i} NVMe VID", "0x" + nvme.Value.Vid.ToString("X4"));
            }

            var ata = IdentifyAta(h);
            if (ata is not null)
            {
                any = true;
                if (!string.IsNullOrWhiteSpace(ata.Value.Serial)) Put(e, $"Disk{i} ATA Serial", ata.Value.Serial);
                if (!string.IsNullOrWhiteSpace(ata.Value.Model)) Put(e, $"Disk{i} ATA Model", ata.Value.Model);
                if (!string.IsNullOrWhiteSpace(ata.Value.Firmware)) Put(e, $"Disk{i} ATA Firmware", ata.Value.Firmware);
            }

            if (!any) { /* bu cihazda identify desteklenmiyor */ }
        }
        return e;
    }

    public static string NvmeDump()
    {
        var sb = new StringBuilder();
        const int protoOffset = 40;
        const int outSize = 8 + protoOffset + 4096;
        for (int i = 0; i < 16; i++)
        {
            using var h = OpenDrive(i);
            if (h.IsInvalid) continue;

            var q = new byte[8 + protoOffset];
            void W(int off, uint v) { BitConverter.GetBytes(v).CopyTo(q, off); }
            W(0, 49); W(4, 0); W(8, 3); W(12, 1); W(16, 1); W(20, 0); W(24, protoOffset); W(28, 4096); W(32, 0);

            IntPtr ip = Marshal.AllocHGlobal(q.Length), op = Marshal.AllocHGlobal(outSize);
            try
            {
                Marshal.Copy(q, 0, ip, q.Length);
                for (int b = 0; b < outSize; b++) Marshal.WriteByte(op, b, 0);
                if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, ip, (uint)q.Length, op, (uint)outSize, out uint ret, IntPtr.Zero))
                {
                    sb.AppendLine($"Disk{i}: IOCTL FAIL err={Marshal.GetLastWin32Error()}");
                    continue;
                }
                var data = new byte[outSize];
                Marshal.Copy(op, data, 0, outSize);
                uint pOff = BitConverter.ToUInt32(data, 24);
                uint sizeField = BitConverter.ToUInt32(data, 4);
                sb.AppendLine($"Disk{i}: ret={ret} sizeField={sizeField} pOff(field@24)={pOff}");
                sb.AppendLine("  hdr[0..64]=" + Convert.ToHexString(data, 0, 64));
                int s = 8 + (int)pOff;
                if (s + 96 <= outSize)
                    sb.AppendLine($"  data@{s}=" + Convert.ToHexString(data, s, 96));
                sb.AppendLine("  data@40=" + Convert.ToHexString(data, 40, 96));
                sb.AppendLine("  data@48=" + Convert.ToHexString(data, 48, 96));
            }
            finally { Marshal.FreeHGlobal(ip); Marshal.FreeHGlobal(op); }
        }
        return sb.ToString();
    }

    private static (string Serial, string Model, string Firmware, string Ieee, ushort Vid)? IdentifyNvme(SafeFileHandle h)
    {
        const int protoOffset = 40;
        const int outSize = 8 + protoOffset + 4096;
        var q = new byte[8 + protoOffset];
        void W(int off, uint v) { BitConverter.GetBytes(v).CopyTo(q, off); }
        W(0, 49);   // StorageDeviceProtocolSpecificProperty
        W(4, 0);    // PropertyStandardQuery
        W(8, 3);    // ProtocolType = NVMe
        W(12, 1);   // DataType = Identify
        W(16, 1);   // CNS = Identify Controller
        W(20, 0);
        W(24, protoOffset);
        W(28, 4096);
        W(32, 0);

        IntPtr inP = Marshal.AllocHGlobal(q.Length);
        IntPtr outP = Marshal.AllocHGlobal(outSize);
        try
        {
            Marshal.Copy(q, 0, inP, q.Length);
            for (int b = 0; b < outSize; b++) Marshal.WriteByte(outP, b, 0);

            if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, inP, (uint)q.Length, outP, (uint)outSize, out _, IntPtr.Zero))
                return null;

            var data = new byte[outSize];
            Marshal.Copy(outP, data, 0, outSize);

            uint pOff = BitConverter.ToUInt32(data, 8 + 16); // ProtocolSpecificData.ProtocolDataOffset
            int start = -1;
            foreach (int cand in new[] { 8 + (int)pOff, (int)pOff, 40, 48 })
            {
                if (cand < 8 || cand + 64 > outSize) continue;
                string snTry = Encoding.ASCII.GetString(data, cand + 4, 20);
                string mnTry = Encoding.ASCII.GetString(data, cand + 0x18, 40);
                if (IsPrintable(snTry) && IsPrintable(mnTry)) { start = cand; break; }
            }
            if (start < 0) return null;

            string Str(int off, int len) => Encoding.ASCII.GetString(data, start + off, len).Trim('\0', ' ');
            string serial = Str(4, 20);
            string model = Str(0x18, 40);
            string fw = Str(0x40, 8);
            byte[] ieee = data.Skip(start + 0x49).Take(3).ToArray();
            string ieeeStr = $"{ieee[0]:X2}{ieee[1]:X2}{ieee[2]:X2}";
            ushort vid = BitConverter.ToUInt16(data, start + 0);
            if (string.IsNullOrWhiteSpace(serial) && string.IsNullOrWhiteSpace(model)) return null;
            return (serial, model, fw, ieeeStr, vid);
        }
        catch { return null; }
        finally { Marshal.FreeHGlobal(inP); Marshal.FreeHGlobal(outP); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ATA_PASS_THROUGH_EX
    {
        public ushort Length;
        public ushort AtaFlags;
        public byte PathId;
        public byte TargetId;
        public byte Lun;
        public byte ReservedAsUchar;
        public uint DataTransferLength;
        public uint TimeOutValue;
        public uint ReservedAsUlong;
        public IntPtr DataBufferOffset;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)] public byte[] PreviousTaskFile;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)] public byte[] CurrentTaskFile;
    }

    private static (string Serial, string Model, string Firmware)? IdentifyAta(SafeFileHandle h)
    {
        int structSize = Marshal.SizeOf<ATA_PASS_THROUGH_EX>();
        int total = structSize + 512;
        IntPtr buf = Marshal.AllocHGlobal(total);
        try
        {
            for (int b = 0; b < total; b++) Marshal.WriteByte(buf, b, 0);

            var apt = new ATA_PASS_THROUGH_EX
            {
                Length = (ushort)structSize,
                AtaFlags = 0x03, // DRDY_REQUIRED | DATA_IN
                DataTransferLength = 512,
                TimeOutValue = 10,
                DataBufferOffset = (IntPtr)structSize,
                PreviousTaskFile = new byte[8],
                CurrentTaskFile = new byte[8]
            };
            apt.CurrentTaskFile[6] = 0xEC; // IDENTIFY DEVICE
            Marshal.StructureToPtr(apt, buf, false);

            if (!DeviceIoControl(h, IOCTL_ATA_PASS_THROUGH, buf, (uint)total, buf, (uint)total, out _, IntPtr.Zero))
                return null;

            var data = new byte[512];
            Marshal.Copy(buf + structSize, data, 0, 512);

            string AtaStr(int byteOff, int words)
            {
                var sb = new StringBuilder();
                for (int w = 0; w < words; w++)
                {
                    byte lo = data[byteOff + w * 2];
                    byte hi = data[byteOff + w * 2 + 1];
                    sb.Append((char)hi).Append((char)lo); // ATA byte-swap
                }
                return sb.ToString().Trim('\0', ' ');
            }

            string serial = AtaStr(20, 10);   // words 10-19
            string fw = AtaStr(46, 4);        // words 23-26
            string model = AtaStr(54, 20);    // words 27-46
            if (string.IsNullOrWhiteSpace(serial) && string.IsNullOrWhiteSpace(model)) return null;
            return (serial, model, fw);
        }
        catch { return null; }
        finally { Marshal.FreeHGlobal(buf); }
    }

    // ================= 4) Disk / Partition GUID (layout) =================

    private const uint IOCTL_DISK_GET_DRIVE_LAYOUT_EX = 0x00070050;

    public static List<Entry> CollectDiskGuids()
    {
        var e = new List<Entry>();
        for (int i = 0; i < 16; i++)
        {
            using var h = OpenDrive(i, 0x80000000); // GENERIC_READ
            if (h.IsInvalid) continue;

            var layout = GetDriveLayout(h);
            if (layout is null) continue;

            uint style = BitConverter.ToUInt32(layout, 0);
            uint count = BitConverter.ToUInt32(layout, 4);
            string styleName = style == 1 ? "GPT" : style == 0 ? "MBR" : "Bilinmiyor";
            Put(e, $"Disk{i} PartitionStyle", styleName);

            if (style == 1)
            {
                var diskGuid = new Guid(layout.AsSpan(8, 16));
                Put(e, $"Disk{i} Disk GUID (GPT)", diskGuid.ToString());

                int entryBase = 0x30;
                int entrySize = 0x90;
                for (int p = 0; p < count; p++)
                {
                    int off = entryBase + p * entrySize;
                    if (off + entrySize > layout.Length) break;
                    uint es = BitConverter.ToUInt32(layout, off);
                    if (es != 1) continue; // sadece GPT girdileri
                    uint pnum = BitConverter.ToUInt32(layout, off + 4);
                    var typeGuid = new Guid(layout.AsSpan(off + 0x10, 16));
                    var partGuid = new Guid(layout.AsSpan(off + 0x20, 16));
                    string name = Encoding.Unicode.GetString(layout, off + 0x38, 72).Trim('\0', ' ');
                    Put(e, $"Disk{i} Part{pnum} TypeGUID", typeGuid.ToString());
                    Put(e, $"Disk{i} Part{pnum} GUID", partGuid.ToString());
                    if (!string.IsNullOrWhiteSpace(name)) Put(e, $"Disk{i} Part{pnum} Name", name);
                }
            }
            else if (style == 0)
            {
                uint sig = BitConverter.ToUInt32(layout, 8);
                Put(e, $"Disk{i} MBR Signature", "0x" + sig.ToString("X8"));
            }
        }
        return e;
    }

    private static byte[]? GetDriveLayout(SafeFileHandle h)
    {
        try
        {
            bool ok = DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, IntPtr.Zero, 0, IntPtr.Zero, 0, out uint need, IntPtr.Zero);
            if (need == 0) return null;

            IntPtr outP = Marshal.AllocHGlobal((int)need);
            try
            {
                if (!DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, IntPtr.Zero, 0, outP, need, out uint ret, IntPtr.Zero))
                    return null;
                var data = new byte[ret];
                Marshal.Copy(outP, data, 0, (int)ret);
                return data;
            }
            finally { Marshal.FreeHGlobal(outP); }
        }
        catch { return null; }
    }

    // ================= 5) PCI aÄŸacÄ± =================

    public static List<Entry> CollectPciTree()
    {
        var e = new List<Entry>();
        foreach (var o in Query(@"root\cimv2", "SELECT * FROM Win32_PnPEntity WHERE PNPDeviceID LIKE 'PCI\\\\%'"))
        {
            string id = S(o, "PNPDeviceID");
            if (string.IsNullOrWhiteSpace(id)) continue;
            string shortId = id.Split('\\').Length > 1 ? string.Join("\\", id.Split('\\').Take(2)) : id;
            Put(e, shortId, S(o, "Name"));
        }
        return e;
    }

    // ================= 6) USB aÄŸacÄ± =================

    public static List<Entry> CollectUsbTree()
    {
        var e = new List<Entry>();
        foreach (var o in Query(@"root\cimv2", "SELECT * FROM Win32_PnPEntity WHERE PNPDeviceID LIKE 'USB\\\\%'"))
        {
            string id = S(o, "PNPDeviceID");
            if (string.IsNullOrWhiteSpace(id)) continue;
            string shortId = id.Split('\\').Length > 1 ? string.Join("\\", id.Split('\\').Take(2)) : id;
            string last = id.Split('\\').LastOrDefault() ?? "";
            string serial = (last.StartsWith("5&") || last.Contains('&')) ? "" : last;
            string val = S(o, "Name");
            if (!string.IsNullOrWhiteSpace(serial)) val += $"   [serial={serial}]";
            Put(e, shortId + (string.IsNullOrEmpty(serial) ? "" : " #" + serial), val);
        }
        return e;
    }

    // ================= 7) AÄŸ derin (GUID / PermanentAddress) =================

    public static List<Entry> CollectNetworkDeep()
    {
        var e = new List<Entry>();
        foreach (var o in Query(@"root\cimv2", "SELECT * FROM Win32_NetworkAdapter WHERE GUID IS NOT NULL"))
        {
            string mac = S(o, "MACAddress");
            string guid = S(o, "GUID");
            string name = S(o, "Name");
            Put(e, $"NIC {name}", $"MAC={mac}  GUID={guid}  PNP={S(o, "PNPDeviceID")}");
        }

        try
        {
            foreach (var o in Query(@"root\StandardCimv2", "SELECT * FROM MSFT_NetAdapter"))
            {
                string desc = S(o, "InterfaceDescription");
                string perm = S(o, "PermanentAddress");
                string cur = S(o, "MacAddress");
                if (!string.IsNullOrWhiteSpace(perm))
                    Put(e, $"PermanentAddress {desc}", $"kalici={perm}  aktif={cur}");
            }
        }
        catch { }
        return e;
    }

    // ================= 8) Platform kimlikleri (registry) =================

    public static List<Entry> CollectPlatformIds()
    {
        var e = new List<Entry>();

        using (var k = Reg(@"SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001"))
            Put(e, "HW Profile GUID", RegS(k, "HwProfileGuid"));

        using (var k = Reg(@"SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName"))
            Put(e, "ActiveComputerName", RegS(k, "ComputerName"));

        using (var k = Reg(@"SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName"))
            Put(e, "ConfiguredComputerName", RegS(k, "ComputerName"));

        using (var k = Reg(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate"))
        {
            Put(e, "SusClientId", RegS(k, "SusClientId"));
            Put(e, "SusClientIdValidation", RegS(k, "SusClientIdValidation"));
        }

        using (var k = Reg(@"SOFTWARE\Microsoft\SQMClient"))
            Put(e, "SQM MachineId", RegS(k, "MachineId"));

        using (var k = Reg(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
        {
            if (k?.GetValue("DigitalProductId") is byte[] dp)
                Put(e, "DigitalProductId SHA-256", Hash(dp));
        }

        try
        {
            foreach (var o in Query(@"root\cimv2", "SELECT * FROM Win32_OperatingSystem"))
            {
                Put(e, "OS SerialNumber", S(o, "SerialNumber"));
                Put(e, "OS InstallDate", S(o, "InstallDate"));
            }
        }
        catch { }

        return e;
    }

    // ================= 9) UEFI / Secure Boot =================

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

    public static List<Entry> CollectUefi()
    {
        var e = new List<Entry>();

        foreach (var v in new[] { "PK", "KEK", "db", "dbx" })
        {
            var data = GetEfiVar(v);
            if (data is not null)
                Put(e, $"SecureBoot {v}", $"{data.Length} bayt  SHA256={HashShort(data)}");
        }

        var order = GetEfiVar("BootOrder");
        if (order is not null && order.Length % 2 == 0)
        {
            var entries = new List<string>();
            for (int i = 0; i + 1 < order.Length; i += 2)
                entries.Add(BitConverter.ToUInt16(order, i).ToString("X4"));
            Put(e, "BootOrder", string.Join(", ", entries));
        }

        var cur = GetEfiVar("BootCurrent");
        if (cur is not null && cur.Length >= 2) Put(e, "BootCurrent", BitConverter.ToUInt16(cur, 0).ToString("X4"));
        var next = GetEfiVar("BootNext");
        if (next is not null && next.Length >= 2) Put(e, "BootNext", BitConverter.ToUInt16(next, 0).ToString("X4"));

        try
        {
            foreach (var o in Query(@"root\cimv2", "SELECT * FROM Win32_ComputerSystem"))
                Put(e, "Hypervisor Present", S(o, "HypervisorPresent"));
        }
        catch { }

        return e;
    }

    // ================= 10) TPM EK sertifikasÄ± (PowerShell) =================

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
            using var proc = Process.Start(psi);
            if (proc is null) return "";
            string output = proc.StandardOutput.ReadToEnd();
            proc.StandardError.ReadToEnd();
            if (!proc.WaitForExit(timeoutMs)) { try { proc.Kill(true); } catch { } }
            return output;
        }
        catch { return ""; }
    }

    public static List<Entry> CollectTpmEk()
    {
        var e = new List<Entry>();
        if (!Elevation.IsAdmin)
        {
            Put(e, "(durum)", "TPM EK icin yonetici gerekli (🛡 ile yeniden baslatin)");
            return e;
        }
        const string script = @"
$out = New-Object System.Collections.Generic.List[string]
try {
  $t = Get-Tpm -ErrorAction Stop
  $out.Add('TPM|' + $t.TpmPresent + '|' + $t.TpmReady + '|' + $t.ManufacturerIdTxt + '|' + $t.ManufacturerVersion + '|' + $t.ManagedAuthLevel)
} catch {}
try {
  $ek = Get-TpmEndorsementKeyInfo -HashAlgorithm SHA256 -ErrorAction Stop
  foreach ($c in $ek.ManufacturerCertificates) { $out.Add('EK|' + $c.Thumbprint + '|' + $c.Subject) }
  foreach ($c in $ek.AdditionalCertificates) { $out.Add('AK|' + $c.Thumbprint + '|' + $c.Subject) }
} catch {}
$out -join ""`n""
";
        string result = RunPowerShell(script, 8000);
        foreach (var raw in result.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0) continue;
            var parts = line.Split('|');
            if (parts[0] == "TPM" && parts.Length >= 6)
            {
                Put(e, "Get-Tpm Present", parts[1]);
                Put(e, "Get-Tpm Ready", parts[2]);
                Put(e, "Get-Tpm ManufacturerIdTxt", parts[3]);
                Put(e, "Get-Tpm ManufacturerVersion", parts[4]);
                Put(e, "Get-Tpm ManagedAuthLevel", parts[5]);
            }
            else if ((parts[0] == "EK" || parts[0] == "AK") && parts.Length >= 2)
            {
                string label = parts[0] == "EK" ? "EK Sertifika" : "EK Ek Sertifika";
                Put(e, label + " Thumbprint", parts[1]);
                if (parts.Length >= 3 && !string.IsNullOrWhiteSpace(parts[2]))
                    Put(e, label + " Subject", parts[2]);
            }
        }

        if (e.Count == 0)
            Put(e, "(durum)", "TPM EK okunamadi (yÃ¶netici ve TPM gerekli)");
        return e;
    }

    // ================= 11) CPU derin =================

    public static List<Entry> CollectCpuDeep()
    {
        var e = new List<Entry>();
        foreach (var o in Query(@"root\cimv2", "SELECT * FROM Win32_Processor"))
        {
            Put(e, "ProcessorId", S(o, "ProcessorId"));
            Put(e, "Manufacturer", S(o, "Manufacturer"));
            Put(e, "Family", S(o, "Family"));
            Put(e, "Stepping", S(o, "Stepping"));
            Put(e, "Revision", S(o, "Revision"));
            Put(e, "MaxClockSpeed", S(o, "MaxClockSpeed") + " MHz");
            Put(e, "CurrentClockSpeed", S(o, "CurrentClockSpeed") + " MHz");
            Put(e, "NumberOfCores", S(o, "NumberOfCores"));
            Put(e, "NumberOfLogicalProcessors", S(o, "NumberOfLogicalProcessors"));
            Put(e, "L2CacheSize", S(o, "L2CacheSize") + " KB");
            Put(e, "L3CacheSize", S(o, "L3CacheSize") + " KB");
            Put(e, "SocketDesignation", S(o, "SocketDesignation"));
            Put(e, "Architecture", S(o, "Architecture"));
            Put(e, "DataWidth", S(o, "DataWidth"));
        }

        using (var k = Reg(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0"))
        {
            if (k?.GetValue("Update Revision") is byte[] rev)
                Put(e, "Microcode Revision", BytesToHex(rev));
            Put(e, "Update Status", RegS(k, "Update Status"));
            Put(e, "ProcessorNameString (Reg)", RegS(k, "ProcessorNameString"));
        }
        return e;
    }

    // ================= 12) MonitÃ¶r EDID =================

    public static List<Entry> CollectEdid()
    {
        var e = new List<Entry>();
        int idx = 0;
        try
        {
            using var displays = Reg(@"SYSTEM\CurrentControlSet\Enum\DISPLAY");
            if (displays is null) return e;

            foreach (var disp in displays.GetSubKeyNames())
            {
                using var dk = displays.OpenSubKey(disp);
                if (dk is null) continue;
                foreach (var inst in dk.GetSubKeyNames())
                {
                    using var ik = dk.OpenSubKey(inst + @"\Device Parameters");
                    if (ik?.GetValue("EDID") is not byte[] edid || edid.Length < 128) continue;
                    idx++;

                    string manu = EdidManufacturer(edid);
                    string name = EdidName(edid);
                    string serial = EdidSerialString(edid);

                    string label = $"EDID {idx}" + (string.IsNullOrWhiteSpace(name) ? "" : $" [{name}]");
                    Put(e, label + " SHA-256", Hash(edid));
                    Put(e, label + " Manufacturer", manu);
                    if (edid.Length >= 18)
                    {
                        int week = edid[16];
                        int year = edid[17] + 1990;
                        Put(e, label + " Uretim", $"{year}/{(week == 0 ? 0 : week)}");
                        int product = edid[10] | (edid[11] << 8);
                        Put(e, label + " ProductCode", "0x" + product.ToString("X4"));
                    }
                    if (!string.IsNullOrWhiteSpace(serial)) Put(e, label + " SerialString", serial);
                    Put(e, label + " Instance", disp + "\\" + inst);
                }
            }
        }
        catch { }
        return e;
    }

    private static string EdidManufacturer(byte[] e)
    {
        if (e.Length < 10) return "";
        int v = (e[8] << 8) | e[9];
        char a = (char)(((v >> 10) & 0x1F) + 'A' - 1);
        char b = (char)(((v >> 5) & 0x1F) + 'A' - 1);
        char c = (char)((v & 0x1F) + 'A' - 1);
        return $"{a}{b}{c}";
    }

    private static string EdidName(byte[] e)
    {
        for (int off = 54; off + 18 <= Math.Min(e.Length, 126); off += 18)
        {
            if (e[off] == 0 && e[off + 1] == 0 && e[off + 2] == 0 && e[off + 3] == 0xFC)
                return Encoding.ASCII.GetString(e, off + 5, 13).Trim('\0', ' ', '\n');
        }
        return "";
    }

    private static string EdidSerialString(byte[] e)
    {
        for (int off = 54; off + 18 <= Math.Min(e.Length, 126); off += 18)
        {
            if (e[off] == 0 && e[off + 1] == 0 && e[off + 2] == 0 && e[off + 3] == 0xFF)
                return Encoding.ASCII.GetString(e, off + 5, 13).Trim('\0', ' ', '\n');
        }
        return "";
    }

    // ================= 13) MountedDevices =================

    public static List<Entry> CollectMountedDevices()
    {
        var e = new List<Entry>();
        try
        {
            using var k = Reg(@"SYSTEM\MountedDevices");
            if (k is null) return e;

            foreach (var name in k.GetValueNames())
            {
                if (!(k.GetValue(name) is byte[] data)) continue;

                string val;
                bool dmio = data.Length == 24 && data[0] == 0x44 && data[1] == 0x4D && data[2] == 0x49 && data[3] == 0x4F;
                if (data.Length == 12)
                {
                    uint sig = BitConverter.ToUInt32(data, 0);
                    long offset = BitConverter.ToInt64(data, 4);
                    val = $"MBR DiskSignature=0x{sig:X8}  Offset=0x{offset:X}";
                }
                else if (dmio)
                {
                    var g = new Guid(data.AsSpan(8, 16));
                    val = "DMIO:ID: GUID=" + g;
                }
                else
                {
                    string s = Encoding.Unicode.GetString(data).TrimEnd('\0');
                    bool looksPath = s.IndexOf('\\') >= 0 || s.Contains("Volume") || s.Contains("USBSTOR") || s.Contains("SCSI");
                    val = looksPath ? s : "0x" + BytesToHex(data, 40);
                }
                Put(e, name, val);
            }
        }
        catch { }
        return e;
    }
}

