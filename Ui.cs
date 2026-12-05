using System.Globalization;

namespace HwIdSnapshot;

internal static class Ui
{
    private static readonly string SettingsFolder = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "HWIDSnapshot");
    private static readonly string SettingsPath = Path.Combine(SettingsFolder, "language.txt");
    public static bool English { get; private set; } = ReadLanguage();

    private static bool ReadLanguage()
    {
        try
        {
            if (File.Exists(SettingsPath))
            {
                string code = File.ReadAllText(SettingsPath).Trim();
                if (code is "tr" or "en") return code == "en";
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return CultureInfo.CurrentUICulture.TwoLetterISOLanguageName != "tr";
    }

    public static void Save(bool english)
    {
        Directory.CreateDirectory(SettingsFolder);
        string temp = SettingsPath + "." + Guid.NewGuid() + ".tmp";
        try
        {
            File.WriteAllText(temp, english ? "en" : "tr");
            File.Move(temp, SettingsPath, true);
            English = english;
        }
        finally { File.Delete(temp); }
    }

    public static string Text(string turkish, string english) => English ? english : turkish;

    // Translate labels only at display time. Saved keys and raw observations remain comparable.
    public static string Label(string key) => English ? key switch
    {
        "Tarama kapsamı" => "Scan coverage",
        "Sistem" => "System",
        "SMBIOS (Ham Tablo)" => "SMBIOS (raw table)",
        "BIOS / Anakart (Registry)" => "BIOS / motherboard (registry)",
        "Islemci (CPU)" => "Processor (CPU)",
        "Diskler (Fiziksel)" => "Physical disks",
        "Birimler (Volume)" => "Volumes",
        "Ag Arayuzleri (MAC)" => "Network interfaces (MAC)",
        "RAM Modulleri" => "Memory modules",
        "Monitorler" => "Monitors",
        "WMI Sistem Kimligi" => "WMI system identity",
        "Disk / NIC PnP Kimlikleri" => "Disk / NIC PnP identifiers",
        "SMBIOS (Tum Tipler)" => "SMBIOS (all types)",
        "ACPI Tablolari" => "ACPI tables",
        "Disk / Partition GUID" => "Disk / partition GUIDs",
        "PCI Agaci" => "PCI device tree",
        "USB Agaci" => "USB device tree",
        "Ag Derin (GUID/MAC)" => "Network details (GUID/MAC)",
        "Platform Kimlikleri" => "Platform identifiers",
        "CPU Derin" => "CPU details",
        "Storage Derin (WWN/NS/SMART)" => "Storage details (WWN/NS/SMART)",
        "Registry Enum Agaci" => "Registry device tree",
        "Ag Ek (DHCP/IPv6/Spoof)" => "Network configuration (DHCP/IPv6/MAC)",
        "GPU Derin" => "GPU details",
        "Pil / Yazici / HID" => "Battery / printers / HID",
        "Boot / UEFI Ek" => "Boot / UEFI details",
        "Lisans / Hesap Kimligi" => "Licensing / account identity",
        "TPM Ek Derin" => "TPM details",
        "Sürücü paketleri" => "Driver packages",
        "Aygıt bağlantısı" => "Device presence",
        "Ekran düzeni" => "Display layout",
        "Yüklü uygulamalar" => "Installed applications",
        "Suruculer (Imzali)" => "Signed drivers",
        "Donanım" => "Hardware",
        "Yapılandırma" => "Configuration",
        "Anlık ölçüm" => "Live measurement",
        "Veri döndü" => "Data returned",
        "Veri dönmedi" => "No data returned",
        "Erişim reddedildi" => "Access denied",
        "Yönetici gerekli" => "Administrator required",
        "Toplayıcı notu" => "Collector note",
        "Hata" => "Error",
        "Sürüm" => "Version",
        "Ad" => "Name",
        "Tarih" => "Date",
        "Yayıncı" => "Publisher",
        "Sağlayıcı" => "Provider",
        "Sınıf" => "Class",
        "Kapsam" => "Scope",
        "Şema" => "Schema",
        "Uygulama" => "Application",
        "Yönetici" => "Administrator",
        "Bilgisayar Adi" => "Computer name",
        "Saat dilimi" => "Time zone",
        "Kullanıcı bölgesi" => "User region",
        "Arayüz dili" => "Interface language",
        "Çözünürlük" => "Resolution",
        "Konum" => "Position",
        "Yön" => "Orientation",
        "Mod" => "Mode",
        _ => key
    } : key;
}
