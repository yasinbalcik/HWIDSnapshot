using System.Text.Json;

namespace HwIdSnapshot;

/// <summary>Snapshot'ları %LOCALAPPDATA%\HWIDSnapshot\snapshots altında JSON olarak saklar.</summary>
public static class SnapshotStore
{
    private static string? _folder;

    public static string Folder
    {
        get
        {
            if (_folder is null)
            {
                _folder = System.IO.Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "HWIDSnapshot", "snapshots");
                Directory.CreateDirectory(_folder);
            }
            return _folder;
        }
    }

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    public static string Save(Snapshot snap)
    {
        string safeHost = string.Join("_", snap.Host.Split(System.IO.Path.GetInvalidFileNameChars()));
        string name = $"snap_{snap.TakenAt:yyyyMMdd_HHmmss}_{safeHost}.json";
        string path = System.IO.Path.Combine(Folder, name);

        int n = 1;
        while (File.Exists(path))
        {
            name = $"snap_{snap.TakenAt:yyyyMMdd_HHmmss}_{safeHost}_{n}.json";
            path = System.IO.Path.Combine(Folder, name);
            n++;
        }

        File.WriteAllText(path, JsonSerializer.Serialize(snap, JsonOpts));
        return path;
    }

    public static List<SnapshotRef> List()
    {
        var result = new List<SnapshotRef>();
        foreach (var file in Directory.GetFiles(Folder, "snap_*.json"))
        {
            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(file));
                var root = doc.RootElement;
                var taken = root.TryGetProperty("TakenAt", out var t) && t.TryGetDateTime(out var dt)
                    ? dt : File.GetLastWriteTime(file);
                var host = root.TryGetProperty("Host", out var h) ? (h.GetString() ?? "") : "";
                result.Add(new SnapshotRef { Path = file, TakenAt = taken, Host = host,
                    Schema = root.TryGetProperty("Schema", out var sc) && sc.TryGetInt32(out var schema) ? schema : 0,
                    Version = root.TryGetProperty("AppVersion", out var ver) ? ver.GetString() ?? "" : "",
                    Condition = root.TryGetProperty("Condition", out var cond) ? cond.GetString() ?? "" : "",
                    Trial = root.TryGetProperty("Trial", out var tr) && tr.ValueKind == JsonValueKind.Number ? tr.GetInt32() : null });
            }
            catch
            {
                // Bozuk dosyayı sessizce atla.
            }
        }
        return result.OrderByDescending(r => r.TakenAt).ToList();
    }

    public static Snapshot Load(string path)
    {
        var snap = JsonSerializer.Deserialize<Snapshot>(File.ReadAllText(path));
        return snap ?? throw new InvalidDataException("Snapshot okunamadı: " + path);
    }

    public static void Delete(string path)
    {
        if (File.Exists(path))
            File.Delete(path);
    }
}
