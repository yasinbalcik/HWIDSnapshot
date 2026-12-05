namespace HwIdSnapshot;

/// <summary>Tek bir kimlik değeri (anahtar + değer).</summary>
public class Entry
{
    public string Key { get; set; } = "";
    public string Value { get; set; } = "";
}

/// <summary>Kimliklerin gruplandığı bölüm (Sistem, SMBIOS, Diskler, MAC...).</summary>
public class Section
{
    public string Name { get; set; } = "";
    public List<Entry> Entries { get; set; } = new();
}

public record ScanResult(string Status, int Count, long Milliseconds);

/// <summary>Belirli bir anda alınmış sistem envanteri.</summary>
public class Snapshot
{
    public DateTime TakenAt { get; set; } = DateTime.Now;
    public string Host { get; set; } = "";
    public List<Section> Sections { get; set; } = new();

    public int Schema { get; set; }
    public string AppVersion { get; set; } = "";
    public bool? Elevated { get; set; }
    public string Condition { get; set; } = "";
    public int? Trial { get; set; }
    public Dictionary<string, ScanResult> Scans { get; set; } = new();

    public int EntryCount => Sections.Sum(s => s.Entries.Count);

    public static Snapshot Capture() => HwidCollector.Capture();

    /// <summary>Düzleştirilmiş (Bölüm|Anahtar -> Değer) harita.</summary>
    public List<(string Section, string Key, string Value)> Flatten()
    {
        var list = new List<(string, string, string)>();
        foreach (var sec in Sections)
            foreach (var e in sec.Entries)
                list.Add((sec.Name, e.Key, e.Value));
        return list;
    }
}

/// <summary>İki snapshot arasındaki tek bir fark satırı.</summary>
public class DiffRow
{
    public string Status { get; set; } = "same"; // same | changed | added | removed
    public string Section { get; set; } = "";
    public string Key { get; set; } = "";
    public string Old { get; set; } = "";
    public string New { get; set; } = "";

    public string DisplayValue => Status switch
    {
        "changed" => $"{Old}   ->   {New}",
        "added" => New,
        "removed" => Old,
        _ => New
    };
}

/// <summary>İki snapshot'ı Bölüm+Anahtar bazında karşılaştırır.</summary>
public static class SnapshotDiff
{
    public static Dictionary<(string Section, string Key), string[]> GroupValues(Snapshot snapshot)
    {
        var entries = snapshot.Flatten();
        if (snapshot.Schema > 0)
        {
            entries.Add((Comparison.Coverage, "Şema", snapshot.Schema.ToString()));
            entries.Add((Comparison.Coverage, "Uygulama", snapshot.AppVersion));
            entries.Add((Comparison.Coverage, "Yönetici", snapshot.Elevated?.ToString() ?? "Bilinmiyor"));
            foreach (var (section, result) in snapshot.Scans)
                entries.Add((Comparison.Coverage, section, result.Status));
        }
        return entries
            .GroupBy(entry => (entry.Section, entry.Key))
            .ToDictionary(group => group.Key, group => group.Select(entry => entry.Value)
                .OrderBy(value => value, StringComparer.Ordinal).ToArray());
    }

    public static List<DiffRow> Compare(Snapshot before, Snapshot after)
    {
        var a = GroupValues(before);
        var b = GroupValues(after);
        DiskMatching.Align(a, b);
        var rows = new List<DiffRow>();
        foreach (var key in a.Keys.Union(b.Keys).OrderBy(k => k.Section, StringComparer.Ordinal)
                     .ThenBy(k => k.Key, StringComparer.Ordinal))
        {
            a.TryGetValue(key, out var oldValues);
            b.TryGetValue(key, out var newValues);
            var old = oldValues ?? [];
            var current = newValues ?? [];
            if (old.SequenceEqual(current)) continue;

            // Cancel matching occurrences, including duplicates.
            int i = 0, j = 0;
            var removed = new List<string>();
            var added = new List<string>();
            while (i < old.Length && j < current.Length)
            {
                int cmp = string.CompareOrdinal(old[i], current[j]);
                if (cmp < 0) removed.Add(old[i++]);
                else if (cmp > 0) added.Add(current[j++]);
                else { i++; j++; }
            }
            removed.AddRange(old.Skip(i));
            added.AddRange(current.Skip(j));
            if (old.Length == 1 && current.Length == 1)
                rows.Add(Row("changed", old[0], current[0]));
            else
            {
                rows.AddRange(removed.Select(value => Row("removed", value, "")));
                rows.AddRange(added.Select(value => Row("added", "", value)));
            }

            DiffRow Row(string status, string previous, string next) => new()
            {
                Section = key.Section, Key = key.Key, Status = status, Old = previous, New = next
            };
        }
        return rows;
    }
}

/// <summary>Diskteki bir snapshot dosyasına işaret eden hafif referans.</summary>
public class SnapshotRef
{
    public string Path { get; set; } = "";
    public DateTime TakenAt { get; set; }
    public string Host { get; set; } = "";

    public int Schema { get; set; }
    public string Version { get; set; } = "";
    public string Condition { get; set; } = "";
    public int? Trial { get; set; }
    public override string ToString() => $"{TakenAt:dd.MM HH:mm:ss} · {Host} · {(Schema == 0 ? Ui.Text("eski kayıt","legacy") : $"v{Version} / {Ui.Text("şema","schema")} {Schema}")}";
}
