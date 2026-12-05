using System.ComponentModel;
using System.Management;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace HwIdSnapshot;

internal static class Inventory
{
    public const string Software = "Yüklü uygulamalar";
    public const string Devices = "Aygıt bağlantısı";
    public const string Displays = "Ekran düzeni";
    public const string Drivers = "Sürücü paketleri";
    public const string Separator = "  ›  ";

    public static List<Entry> Programs()
    {
        var result = new List<Entry>();
        foreach (var hive in new[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser })
        {
            var views = Environment.Is64BitOperatingSystem && hive == RegistryHive.LocalMachine
                ? new[] { RegistryView.Registry64, RegistryView.Registry32 } : new[] { RegistryView.Default };
            foreach (var view in views)
            {
                using var root = RegistryKey.OpenBaseKey(hive, view);
                using var uninstall = root.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
                if (uninstall is null) continue;
                foreach (string id in uninstall.GetSubKeyNames())
                {
                    using var item = uninstall.OpenSubKey(id);
                    if (item?.GetValue("DisplayName") is not string name) continue;
                    string scope = hive == RegistryHive.LocalMachine ? "Bilgisayar" : "Kullanıcı";
                    string group = $"{name} [{scope} · {view} · {id}]";
                    Add(result, group, "Sürüm", item.GetValue("DisplayVersion")?.ToString());
                    Add(result, group, "Yayıncı", item.GetValue("Publisher")?.ToString());
                    Add(result, group, "Kapsam", scope);
                }
            }
        }
        return result;
    }

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    private static extern uint CM_Get_Device_ID_List_SizeW(out uint length, string? filter, uint flags);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    private static extern uint CM_Get_Device_ID_ListW(string? filter, [Out] char[] buffer, uint length, uint flags);

    private static string[] DeviceIds(uint flags)
    {
        for (int attempt = 0; attempt < 4; attempt++)
        {
            uint code = CM_Get_Device_ID_List_SizeW(out uint length, null, flags);
            if (code != 0) throw new IOException($"PnP liste boyutu: {code}");
            var buffer = new char[length];
            code = CM_Get_Device_ID_ListW(null, buffer, length, flags);
            if (code == 0) return new string(buffer).Split('\0', StringSplitOptions.RemoveEmptyEntries);
            if (code != 0x1A) throw new IOException($"PnP listesi: {code}");
        }
        throw new IOException("Tarama sırasında aygıt listesi değişti.");
    }

    public static List<Entry> Presence()
    {
        var all = DeviceIds(0);
        var present = DeviceIds(0x100).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return all.Union(present, StringComparer.OrdinalIgnoreCase)
            .Select(id => new Entry { Key = id, Value = present.Contains(id) ? "Bağlı" : "Kayıtlı, bağlı değil" }).ToList();
    }

    public static List<Entry> SignedDrivers()
    {
        var entries = new List<Entry>();
        using var query = new ManagementObjectSearcher("SELECT DeviceID, DeviceName, DriverVersion, DriverDate, DriverProviderName, DeviceClass, InfName FROM Win32_PnPSignedDriver WHERE DriverVersion IS NOT NULL");
        using var results = query.Get();
        foreach (ManagementObject item in results)
        {
            using (item)
            {
                string? id = item["DeviceID"]?.ToString();
                if (string.IsNullOrEmpty(id)) continue;
                foreach (var (property, label) in new[] { ("DeviceName","Ad"), ("DriverVersion","Sürüm"),
                    ("DriverDate","Tarih"), ("DriverProviderName","Sağlayıcı"), ("DeviceClass","Sınıf"), ("InfName","INF") })
                    Add(entries, id, label, item[property]?.ToString());
            }
        }
        return entries;
    }

    private static void Add(List<Entry> entries, string group, string field, string? value)
    {
        if (!string.IsNullOrWhiteSpace(value)) entries.Add(new Entry { Key = group + Separator + field, Value = value });
    }

    // Win32 DISPLAYCONFIG structures use a 4-byte aligned LUID and 32-bit BOOL.
    [StructLayout(LayoutKind.Sequential)]
    private struct Adapter { public uint Low; public int High; public override string ToString() => $"{High:X8}{Low:X8}"; }
    [StructLayout(LayoutKind.Sequential)]
    private struct Source { public Adapter Adapter; public uint Id, Mode, Flags; }
    [StructLayout(LayoutKind.Sequential)]
    private struct Target
    {
        public Adapter Adapter;
        public uint Id, Mode, Output, Rotation, Scaling, RateNumerator, RateDenominator, Scan, Available, Flags;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct DisplayPath { public Source Source; public Target Target; public uint Flags; }
    [StructLayout(LayoutKind.Explicit, Size = 64)]
    private struct DisplayMode
    {
        [FieldOffset(0)] public uint Type;
        [FieldOffset(16)] public uint Width;
        [FieldOffset(20)] public uint Height;
        [FieldOffset(28)] public int X;
        [FieldOffset(32)] public int Y;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct DeviceHeader { public uint Type, Size; public Adapter Adapter; public uint Id; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct TargetName
    {
        public DeviceHeader Header;
        public uint Flags, Technology;
        public ushort Manufacturer, Product;
        public uint Connector;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string Friendly;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string DevicePath;
    }
    [DllImport("user32.dll")]
    private static extern int GetDisplayConfigBufferSizes(uint flags, out uint paths, out uint modes);
    [DllImport("user32.dll")]
    private static extern int QueryDisplayConfig(uint flags, ref uint count, [Out] DisplayPath[] paths,
        ref uint modeCount, [Out] DisplayMode[] modes, IntPtr topology);
    [DllImport("user32.dll")]
    private static extern int DisplayConfigGetDeviceInfo(ref TargetName name);

    public static List<Entry> ScreenLayout()
    {
        const uint activePaths = 2;
        for (int attempt = 0; attempt < 4; attempt++)
        {
            int rc = GetDisplayConfigBufferSizes(activePaths, out uint count, out uint modeCount);
            if (rc != 0) throw new Win32Exception(rc);
            var paths = new DisplayPath[count];
            var modes = new DisplayMode[modeCount];
            rc = QueryDisplayConfig(activePaths, ref count, paths, ref modeCount, modes, IntPtr.Zero);
            if (rc == 122) continue;
            if (rc != 0) throw new Win32Exception(rc);
            var entries = new List<Entry>();
            var active = paths.Take((int)count).ToList();
            foreach (var path in active)
            {
                var name = new TargetName { Header = new DeviceHeader { Type = 2, Size = (uint)Marshal.SizeOf<TargetName>(),
                    Adapter = path.Target.Adapter, Id = path.Target.Id } };
                string id = DisplayConfigGetDeviceInfo(ref name) == 0 && !string.IsNullOrEmpty(name.DevicePath)
                    ? name.DevicePath : $"{path.Target.Adapter}/{path.Target.Id}";
                Add(entries, id, "Ad", name.Friendly);
                bool clone = active.Count(p => p.Source.Adapter.Equals(path.Source.Adapter) && p.Source.Id == path.Source.Id) > 1;
                Add(entries, id, "Mod", clone ? "Çoğaltılmış" : count == 1 ? "Tek ekran" : "Genişletilmiş");
                Add(entries, id, "Yön", path.Target.Rotation switch { 1 => "0°", 2 => "90°", 3 => "180°", 4 => "270°", _ => "Bilinmiyor" });
                if (path.Source.Mode < modeCount && modes[path.Source.Mode].Type == 1)
                {
                    var mode = modes[path.Source.Mode];
                    Add(entries, id, "Çözünürlük", $"{mode.Width} × {mode.Height}");
                    Add(entries, id, "Konum", $"{mode.X}, {mode.Y}");
                }
            }
            return entries;
        }
        throw new IOException("Ekran düzeni tarama sırasında değişti.");
    }
}
