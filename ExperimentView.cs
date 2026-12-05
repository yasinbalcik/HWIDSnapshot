namespace HwIdSnapshot;

internal sealed class ExperimentView : UserControl
{
    private readonly ComboBox first = ComparisonForm.Picker(), second = ComparisonForm.Picker();
    private readonly Label summary = ComparisonForm.Caption("");
    private readonly DataGridView grid = ComparisonForm.Table();
    private readonly Dictionary<string,List<SnapshotRef>> groups;
    private readonly TextBox search = new() { Width = 160, PlaceholderText = Ui.Text("Alan ara", "Search fields") };
    private readonly List<(string Section,string Key,string A,string B,string Overlap)> results = [];

    public ExperimentView(List<SnapshotRef> records)
    {
        Dock = DockStyle.Fill;
        groups = records.Where(r => r.Condition.Length > 0).GroupBy(r => r.Condition,StringComparer.Ordinal)
            .ToDictionary(g => g.Key,g => g.OrderBy(r => r.Trial).ThenBy(r => r.TakenAt).ToList());
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3 };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize)); layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent,100));
        var bar = ComparisonForm.Bar();
        bar.Controls.AddRange([ComparisonForm.Caption(Ui.Text("Koşul A", "Condition A")),first,ComparisonForm.Caption(Ui.Text("Koşul B", "Condition B")),second,search]);
        layout.Controls.Add(bar,0,0); layout.Controls.Add(summary,0,1); layout.Controls.Add(grid,0,2);
        Controls.Add(layout);
        foreach (var col in new[] { Ui.Text("Bölüm", "Section"),Ui.Text("Alan", "Field"),Ui.Text("A · farklı / gözlem", "A · distinct / observed"),Ui.Text("B · farklı / gözlem", "B · distinct / observed"),Ui.Text("Ortak değer sayısı", "Shared values") }) grid.Columns.Add(col,col);
        first.Items.AddRange(groups.Keys.Order().ToArray());
        second.Items.AddRange(groups.Keys.Order().ToArray());
        if (groups.Count > 0) first.SelectedIndex = 0;
        if (groups.Count > 1) second.SelectedIndex = 1;
        first.SelectedIndexChanged += (_,_) => Analyze();
        second.SelectedIndexChanged += (_,_) => Analyze();
        search.TextChanged += (_,_) => Display();
        VisibleChanged += (_,_) => { if (Visible) Analyze(); };
        summary.Text = Ui.Text("Deney için snapshot alırken koşul ve isteğe bağlı tekrar numarasını gir.", "Enter a condition and optional trial number when capturing a snapshot.");
    }

    private void Analyze()
    {
        results.Clear();
        if (first.SelectedItem is not string a) return;
        var b = second.SelectedItem as string;
        try
        {
            var left = groups[a].Select(r => SnapshotDiff.GroupValues(SnapshotStore.Load(r.Path))).ToList();
            var right = b == null ? [] : groups[b].Select(r => SnapshotDiff.GroupValues(SnapshotStore.Load(r.Path))).ToList();
            foreach (var key in left.Concat(right).SelectMany(record => record.Keys).Distinct().OrderBy(k => k.Section).ThenBy(k => k.Key))
            {
                var l = Values(left,key);
                var r = Values(right,key);
                int overlap = l.Unique.Count(value => r.Unique.Any(v => value.SequenceEqual(v)));
                results.Add((Ui.Label(key.Section),Ui.Label(key.Key),$"{l.Unique.Count} / {l.Count}",b == null ? "—" : $"{r.Unique.Count} / {r.Count}",b == null ? "—" : overlap.ToString()));
            }
            string Trials(string condition) => string.Join(", ",groups[condition].Select(r => r.Trial?.ToString() ?? "–"));
            summary.Text = Ui.Text($"A · {left.Count} kayıt / {groups[a].Select(r => r.Host).Distinct().Count()} bilgisayar adı (tekrar {Trials(a)})", $"A · {left.Count} records / {groups[a].Select(r => r.Host).Distinct().Count()} host names (trials {Trials(a)})") + (b == null ? "" : Ui.Text($"    B · {right.Count} kayıt / {groups[b].Select(r => r.Host).Distinct().Count()} bilgisayar adı (tekrar {Trials(b)})", $"    B · {right.Count} records / {groups[b].Select(r => r.Host).Distinct().Count()} host names (trials {Trials(b)})"))
                + Ui.Text("    Eksik alanlar gözlem sayısına girmez.", "    Missing fields are excluded from observation counts.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        { results.Clear(); summary.Text = ex.Message; }
        Display();
    }

    private static (List<string[]> Unique,int Count) Values(List<Dictionary<(string Section,string Key),string[]>> records,(string,string) key)
    {
        var unique = new List<string[]>(); int count = 0;
        foreach (var record in records)
        {
            if (!record.TryGetValue(key,out var val)) continue;
            count++;
            if (!unique.Any(other => val.SequenceEqual(other))) unique.Add(val);
        }
        return (unique,count);
    }

    private void Display()
    {
        grid.Rows.Clear();
        foreach (var r in results.Where(x => (x.Section + " " + x.Key).Contains(search.Text,StringComparison.CurrentCultureIgnoreCase)))
            grid.Rows.Add(r.Section,r.Key,r.A,r.B,r.Overlap);
    }
}
