namespace HwIdSnapshot;

internal static class DiskMatching
{
    public const string Section = "Diskler (Fiziksel)";
    public static void Align(Dictionary<(string Section, string Key), string[]> before,
        Dictionary<(string Section, string Key), string[]> after)
    {
        var old = Disks(before);
        var current = Disks(after);
        if (old.Count == 0 || current.Count == 0) return;
        // Match unique serials even when Windows changes the disk ordinal.
        var names = new Dictionary<string,string>();
        foreach (var (slot, serial) in current)
        {
            var matches = old.Where(d => serial.Length > 0 && d.Value == serial).ToList();
            if (matches.Count == 1 && current.Values.Count(s => s == serial) == 1)
                names[slot] = matches[0].Key;
            else if (old.TryGetValue(slot,out var prior) && prior == serial &&
                before.Where(p => p.Key.Section == Section && p.Key.Key.StartsWith(slot + " ",StringComparison.Ordinal))
                    .All(p => after.TryGetValue(p.Key,out var v) && p.Value.SequenceEqual(v)) &&
                before.Keys.Count(k => k.Section == Section && k.Key.StartsWith(slot + " ",StringComparison.Ordinal)) ==
                after.Keys.Count(k => k.Section == Section && k.Key.StartsWith(slot + " ",StringComparison.Ordinal)) &&
                (serial.Length == 0 || current.Values.Count(s => s == serial) > 1 || matches.Count > 1))
                names[slot] = slot;
            else if (old.ContainsKey(slot))
                names[slot] = slot + " (eşleşme belirsiz · sonra)";
            else names[slot] = slot;
        }
        var changed = after.Where(kv => kv.Key.Section == Section).ToArray();
        foreach (var item in changed) after.Remove(item.Key);
        foreach (var item in changed)
        {
            string key = item.Key.Key;
            int split = key.Length > 5 ? key.IndexOf(' ', 5) : -1;
            if (split > 0 && names.TryGetValue(key[..split], out string? label))
                key = label + key[split..];
            after[(Section,key)] = item.Value;
        }
    }

    private static Dictionary<string,string> Disks(Dictionary<(string Section,string Key),string[]> values)
    {
        var result = new Dictionary<string,string>();
        foreach (var (section,key) in values.Keys.Where(k => k.Section == Section && k.Key.StartsWith("Disk ")))
        {
            int end = key.IndexOf(' ',5);
            if (end < 0) continue;
            string slot = key[..end];
            result[slot] = values.TryGetValue((section,slot + " Serial"), out var serial) && serial.Length == 1 ? serial[0] : "";
        }
        return result;
    }
}

internal static class Comparison
{
    public const string Coverage = "Tarama kapsamı";
    public static string Category(DiffRow row, Snapshot before, Snapshot after)
    {
        if (row.Section == Coverage || row.Key is "(durum)" or "(hata)") return Coverage;
        if (row.Status is "added" or "removed")
        {
            var other = row.Status == "added" ? before : after;
            if (other.Scans.TryGetValue(row.Section, out var result))
            {
                if (result.Status != "Veri döndü") return Coverage;
            }
            else if (!other.Sections.Any(s => s.Name == row.Section)) return Coverage;
        }
        string key = row.Key;
        if (key.StartsWith("Win32_Battery ",StringComparison.Ordinal) || key == "PCR Update Counter") return "Anlık ölçüm";
        if (row.Section == "GPU Derin" && (key.EndsWith(" DriverVersion") || key.EndsWith(" DriverDate") || key.EndsWith(" Mode")))
            return "Yapılandırma";
        if (new[] { "Sicaklik","PowerCycles","PowerOnHours","UnsafeShutdowns","MediaErrors","DataWritten","PercentageUsed","LastBootUpTime" }
            .Any(s => key.Contains(s,StringComparison.OrdinalIgnoreCase))) return "Anlık ölçüm";
        if (row.Section is Inventory.Software or Inventory.Drivers or Inventory.Displays or "Sistem" or "Suruculer (Imzali)"
            or "Platform Kimlikleri" or "Lisans / Hesap Kimligi" || row.Section.StartsWith("Boot") || row.Section.StartsWith("Ag Ek"))
            return "Yapılandırma";
        return "Donanım";
    }

    public static (string Group,string Field) Split(DiffRow row)
    {
        int end = row.Key.IndexOf(Inventory.Separator,StringComparison.Ordinal);
        if (end >= 0) return (row.Key[..end],row.Key[(end + Inventory.Separator.Length)..]);
        if (row.Section is "RAM Modulleri" or "Monitorler" or "Monitor EDID" or "GPU Derin")
        {
            int last = row.Key.LastIndexOf(' ');
            if (last > 0 && (row.Section != "GPU Derin" || last > 3)) return (row.Key[..last],row.Key[(last+1)..]);
            if (row.Section == "GPU Derin") return (row.Key,"Ad");
        }
        if (row.Key.StartsWith("Disk",StringComparison.Ordinal))
        {
            int digit = 4;
            if (row.Key.Length > digit && row.Key[digit]==' ') digit++;
            int cursor = digit;
            while (cursor < row.Key.Length && char.IsDigit(row.Key[cursor])) cursor++;
            if (cursor > digit && cursor < row.Key.Length)
            {
                if (row.Key[cursor..].StartsWith(" (eşleşme belirsiz")) cursor = row.Key.IndexOf(')',cursor)+1;
                return (row.Key[..cursor],row.Key[cursor..].TrimStart());
            }
        }
        return (row.Section,row.Key);
    }

    public static (int Start,int OldLength,int NewLength) Range(string a,string b)
    {
        int start = 0, tail = 0, min = Math.Min(a.Length,b.Length);
        while (start < min && a[start] == b[start]) start++;
        while (tail < min-start && a[^(tail+1)] == b[^(tail+1)]) tail++;
        return (start,a.Length-start-tail,b.Length-start-tail);
    }
}

internal record ReferenceSetting(string Path,string Name)
{
    private static string FilePath => System.IO.Path.Combine(SnapshotStore.Folder,"baseline.json");
    public static ReferenceSetting? Load()
    {
        if (!File.Exists(FilePath)) return null;
        try { return System.Text.Json.JsonSerializer.Deserialize<ReferenceSetting>(File.ReadAllText(FilePath)); }
        catch (System.Text.Json.JsonException) { return null; }
    }
    public void Save()
    {
        string temp = FilePath + "." + Guid.NewGuid() + ".tmp";
        try
        {
            File.WriteAllText(temp,System.Text.Json.JsonSerializer.Serialize(this));
            File.Move(temp,FilePath,true);
        }
        finally { File.Delete(temp); }
    }
}

