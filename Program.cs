using System.Text.Json;

namespace HwIdSnapshot;

internal static class Program
{
    private static readonly JsonSerializerOptions JsonOut = new()
    {
        WriteIndented = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    [STAThread]
    static void Main(string[] args)
    {
        string? mode = args.Length > 0 ? args[0].ToLowerInvariant() : null;

        try
        {
            switch (mode)
            {
                case "--nvmedump":
                    Console.WriteLine(DeepCollector2.NvmeDump());
                    return;

                case "--pcr":
                    foreach (var en in PcrCollector.Collect())
                        Console.WriteLine($"{en.Key,-22} = {en.Value}");
                    return;

                case "--capture":
                    DoCapture(args);
                    return;

                case "--diff":
                    DoDiff(args);
                    return;

                case "--diff-csv":
                    DoDiffCsv(args);
                    return;

                case "--diff-html":
                    DoDiffHtml(args);
                    return;

                case "--csv":
                    DoCsv(args);
                    return;

                case "--html":
                    DoHtml(args);
                    return;

                case "--watch":
                    DoWatch(args);
                    return;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("HATA: " + ex.Message);
            Environment.Exit(1);
            return;
        }

        // GUI
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);

        Application.ThreadException += (_, e) => LogFatal(e.Exception);
        AppDomain.CurrentDomain.UnhandledException += (_, e) => LogFatal(e.ExceptionObject as Exception);

        try
        {
            string condition = "";
            decimal trial = 0;
            while (true)
            {
                using var window = new MainForm(condition, trial);
                Application.Run(window);
                if (!window.ReloadLanguage) break;
                condition = window.Condition;
                trial = window.Trial;
            }
        }
        catch (Exception ex)
        {
            LogFatal(ex);
            throw;
        }
    }

    // ---------------- CLI modları ----------------

    private static void DoCapture(string[] args)
    {
        var snap = Snapshot.Capture();
        string path = args.Length > 1 ? args[1] : SnapshotStore.Save(snap);
        if (args.Length > 1)
            File.WriteAllText(path, JsonSerializer.Serialize(snap, JsonOut));

        Console.WriteLine($"OK: {snap.Sections.Count} bolum, {snap.EntryCount} deger");
        Console.WriteLine("Dosya: " + path);
        if (Environment.GetEnvironmentVariable("HWID_TIMING") == "1")
        {
            foreach (var kv in HwidCollector.LastTimings.OrderByDescending(k => k.Value))
                Console.WriteLine($"  TIMING {kv.Key,-34} {kv.Value,8:N0} ms");
        }
        foreach (var sec in snap.Sections)
            Console.WriteLine($"  [{sec.Name}] {sec.Entries.Count} deger");
    }

    private static Snapshot LoadSnap(string path)
        => JsonSerializer.Deserialize<Snapshot>(File.ReadAllText(path))
           ?? throw new InvalidDataException("Snapshot okunamadi: " + path);

    private static void DoDiff(string[] args)
    {
        if (args.Length < 3) { Console.Error.WriteLine("Kullanim: --diff <a.json> <b.json>"); return; }
        var a = LoadSnap(args[1]);
        var b = LoadSnap(args[2]);
        var diff = SnapshotDiff.Compare(a, b);

        Console.WriteLine($"Önce:  {a.TakenAt:dd.MM.yyyy HH:mm:ss}  ({a.Host})");
        Console.WriteLine($"Sonra: {b.TakenAt:dd.MM.yyyy HH:mm:ss}  ({b.Host})");
        Console.WriteLine(new string('-', 90));

        if (diff.Count == 0)
        {
            Console.WriteLine("Değişiklik yok.");
            return;
        }

        foreach (var d in diff)
        {
            string tag = d.Status switch { "changed" => "DEĞİŞTİ", "added" => "EKLENDİ", _ => "KALKTI " };
            Console.WriteLine($"[{tag}] {d.Section} / {d.Key}");
            if (d.Status == "changed") Console.WriteLine($"           {d.Old}  ->  {d.New}");
            else Console.WriteLine($"           {d.DisplayValue}");
        }
        Console.WriteLine(new string('-', 90));
        Console.WriteLine($"Toplam: {diff.Count(d => d.Status == "changed")} değişti, {diff.Count(d => d.Status == "added")} eklendi, {diff.Count(d => d.Status == "removed")} kalktı.");
    }

    private static void DoDiffCsv(string[] args)
    {
        if (args.Length < 4) { Console.Error.WriteLine("Kullanim: --diff-csv <a.json> <b.json> <cikti.csv>"); return; }
        var csv = Exporters.DiffToCsv(LoadSnap(args[1]), LoadSnap(args[2]));
        File.WriteAllText(args[3], csv, System.Text.Encoding.UTF8);
        Console.WriteLine("Yazildi: " + args[3]);
    }

    private static void DoDiffHtml(string[] args)
    {
        if (args.Length < 4) { Console.Error.WriteLine("Kullanim: --diff-html <a.json> <b.json> <cikti.html>"); return; }
        var html = Exporters.DiffToHtml(LoadSnap(args[1]), LoadSnap(args[2]));
        File.WriteAllText(args[3], html, System.Text.Encoding.UTF8);
        Console.WriteLine("Yazildi: " + args[3]);
    }

    private static void DoCsv(string[] args)
    {
        if (args.Length < 3) { Console.Error.WriteLine("Kullanim: --csv <snapshot.json> <cikti.csv>"); return; }
        var csv = Exporters.ToCsv(LoadSnap(args[1]));
        File.WriteAllText(args[2], csv, new System.Text.UTF8Encoding(true));
        Console.WriteLine("Yazildi: " + args[2]);
    }

    private static void DoHtml(string[] args)
    {
        if (args.Length < 3) { Console.Error.WriteLine("Kullanim: --html <snapshot.json> <cikti.html>"); return; }
        var snap = LoadSnap(args[1]);
        File.WriteAllText(args[2], Exporters.ToHtml(snap, "HWID Snapshot"), System.Text.Encoding.UTF8);
        Console.WriteLine("Yazildi: " + args[2]);
    }

    private static void DoWatch(string[] args)
    {
        if (args.Length < 2) { Console.Error.WriteLine("Kullanim: --watch <saniye> [adet]"); return; }
        int interval = Math.Max(1, int.Parse(args[1]));
        int count = args.Length > 2 ? Math.Max(0, int.Parse(args[2])) : 0; // 0 = sonsuz

        string dir = Path.Combine(Path.GetDirectoryName(SnapshotStore.Folder) ?? SnapshotStore.Folder, "watch");
        Directory.CreateDirectory(dir);
        string logPath = Path.Combine(dir, "changes.log");

        Console.WriteLine($"İzleme başladi: her {interval} sn, {(count == 0 ? "sonsuz" : count + " kez")}. Klasör: {dir}");
        Console.WriteLine("Durdurmak için Ctrl+C.");

        Snapshot? prev = null;
        int iter = 0;
        while (true)
        {
            var snap = Snapshot.Capture();
            string file = Path.Combine(dir, $"watch_{snap.TakenAt:yyyyMMdd_HHmmss}.json");
            File.WriteAllText(file, JsonSerializer.Serialize(snap, JsonOut));
            Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] Snapshot #{iter + 1}: {snap.EntryCount} deger -> {Path.GetFileName(file)}");

            if (prev is not null)
            {
                var diff = SnapshotDiff.Compare(prev, snap);
                if (diff.Count == 0)
                {
                    Console.WriteLine("   (değişiklik yok)");
                }
                else
                {
                    foreach (var d in diff)
                    {
                        string tag = d.Status switch { "changed" => "DEĞİŞTİ", "added" => "EKLENDİ", _ => "KALKTI " };
                        Console.WriteLine($"   [{tag}] {d.Section} / {d.Key}: {d.DisplayValue}");
                    }
                    File.AppendAllText(logPath,
                        $"[{DateTime.Now:O}] {diff.Count} fark: " +
                        string.Join(" ; ", diff.Select(d => $"{d.Status}:{d.Section}/{d.Key}")) + Environment.NewLine);
                }
            }

            prev = snap;
            iter++;
            if (count > 0 && iter >= count) break;
            Thread.Sleep(interval * 1000);
        }
    }

    private static void LogFatal(Exception? ex)
    {
        try
        {
            string path = Path.Combine(Path.GetTempPath(), "hwidsnapshot_error.log");
            File.AppendAllText(path, $"[{DateTime.Now:O}] {ex}\n\n");
        }
        catch { }
    }
}
