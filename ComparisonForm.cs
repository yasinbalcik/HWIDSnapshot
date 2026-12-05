namespace HwIdSnapshot;

internal sealed class ComparisonForm : Form
{
    private readonly ComboBox before = Picker(), after = Picker(), filter = Picker();
    private readonly TextBox referenceName = new() { Width = 145, PlaceholderText = Ui.Text("Referans adı", "Reference name") };
    private readonly TreeView devices = new() { Dock = DockStyle.Fill, HideSelection = false, BorderStyle = BorderStyle.None };
    private readonly DataGridView grid = Table();
    private readonly RichTextBox previous = Detail(), next = Detail();
    private readonly Label summary = new() { AutoSize = true, Padding = new Padding(6) };
    private List<DiffRow> differences = [];
    private Snapshot? oldSnapshot, newSnapshot;
    private bool loading;
    private readonly SplitContainer split = new() { Dock = DockStyle.Fill };
    private static readonly Color Ink = Color.FromArgb(28,42,55);
    private static readonly Color Gold = Color.FromArgb(255,222,147);

    public ComparisonForm(List<SnapshotRef> records, SnapshotRef? first, SnapshotRef? last, bool experiments = false)
    {
        Text = Ui.Text("Kayıt karşılaştırması", "Compare snapshots");
        Size = new Size(1220,800);
        MinimumSize = new Size(850,580);
        StartPosition = FormStartPosition.CenterParent;
        Font = new Font("Segoe UI",9.5f);
        var tabs = new TabControl { Dock = DockStyle.Fill };
        Controls.Add(tabs);
        var comparison = new TabPage(Ui.Text("Karşılaştırma", "Comparison"));
        var trials = new TabPage(Ui.Text("Deney sonuçları", "Experiment results"));
        tabs.TabPages.AddRange([comparison,trials]);
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 4, ColumnCount = 1, Padding = new Padding(8) };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent,100));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute,145));
        comparison.Controls.Add(layout);
        var selection = Bar();
        before.Width = after.Width = 310;
        selection.Controls.AddRange([Caption(Ui.Text("Önce", "Before")),before,Caption(Ui.Text("Sonra", "After")),after]);
        layout.Controls.Add(selection,0,0);

        var commands = Bar();
        var pin = new Button { Text = Ui.Text("Önce kaydını sabitle", "Pin baseline"), AutoSize = true };
        commands.Controls.AddRange([referenceName,pin,Caption(Ui.Text("Tür", "Type")),filter,summary]);
        filter.Items.AddRange([Ui.Text("Tümü", "All"),Ui.Text("Donanım", "Hardware"),Ui.Text("Yapılandırma", "Configuration"),Ui.Text("Anlık ölçüm", "Live measurement"),Ui.Label(Comparison.Coverage)]);
        filter.SelectedIndex = 0;
        layout.Controls.Add(commands,0,1);
        layout.Controls.Add(split,0,2);
        split.Panel1.Controls.Add(devices);
        split.Panel2.Controls.Add(grid);
        foreach (var col in new[] { Ui.Text("Durum", "Status"),Ui.Text("Alan", "Field"),Ui.Text("Önce", "Before"),Ui.Text("Sonra", "After") }) grid.Columns.Add(col,col);
        grid.Columns[0].FillWeight = 55;
        grid.Columns[1].FillWeight = 90;
        grid.SelectionChanged += (_,_) => ShowDetails();
        grid.CellPainting += PaintRange;
        devices.AfterSelect += (_,_) => ShowRows();

        var details = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1 };
        details.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,50));
        details.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,50));
        details.Controls.Add(ValuePanel(Ui.Text("Önce", "Before"),previous),0,0);
        details.Controls.Add(ValuePanel(Ui.Text("Sonra", "After"),next),1,0);
        layout.Controls.Add(details,0,3);
        var baseline = ReferenceSetting.Load();
        var pinned = records.FirstOrDefault(r => r.Path == baseline?.Path);

        before.Items.AddRange(records.ToArray());
        after.Items.AddRange(records.ToArray());
        before.SelectedItem = records.FirstOrDefault(r => r.Path == first?.Path) ?? pinned ?? records.Skip(1).FirstOrDefault() ?? records.FirstOrDefault();
        after.SelectedItem = records.FirstOrDefault(r => r.Path == last?.Path) ?? records.FirstOrDefault();
        pin.Click += (_,_) =>
        {
            if (before.SelectedItem is not SnapshotRef r) return;
            string name = referenceName.Text.Trim();
            if (name.Length == 0) { summary.Text = Ui.Text("Referansa bir ad ver.", "Enter a reference name."); referenceName.Focus(); return; }
            try { baseline = new ReferenceSetting(r.Path,name); baseline.Save(); summary.Text = Ui.Text($"Sabit referans · {name}", $"Pinned baseline · {name}"); }
            catch (IOException ex) { summary.Text = ex.Message; }
        };
        void ShowReferenceName() => referenceName.Text = (before.SelectedItem as SnapshotRef)?.Path == baseline?.Path ? baseline?.Name ?? "" : "";
        ShowReferenceName();
        before.SelectedIndexChanged += (_,_) => { ShowReferenceName(); Compare(); };
        after.SelectedIndexChanged += (_,_) => Compare();
        filter.SelectedIndexChanged += (_,_) => GroupRows();
        var experimentView = new ExperimentView(records);
        trials.Controls.Add(experimentView);
        tabs.SelectedTab = experiments ? trials : comparison;
        Shown += (_,_) => { split.SplitterDistance = Math.Min(320,split.Width/3); Compare(); };
    }

    internal static ComboBox Picker() => new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 150, DropDownWidth = 440 };
    internal static FlowLayoutPanel Bar() => new() { AutoSize = true, Dock = DockStyle.Fill, WrapContents = true, Padding = new Padding(2) };
    internal static Label Caption(string text) => new() { Text = text, AutoSize = true, Margin = new Padding(6,7,2,0) };
    internal static DataGridView Table()
    {
        var table = new DataGridView { Dock = DockStyle.Fill, ReadOnly = true, RowHeadersVisible = false,
            AllowUserToAddRows = false, AllowUserToDeleteRows = false, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            MultiSelect = false, SelectionMode = DataGridViewSelectionMode.FullRowSelect, BorderStyle = BorderStyle.None,
            BackgroundColor = Color.White, EnableHeadersVisualStyles = false, ColumnHeadersHeight = 32 };
        table.ColumnHeadersDefaultCellStyle.BackColor = Ink;
        table.ColumnHeadersDefaultCellStyle.ForeColor = Color.White;
        table.AlternatingRowsDefaultCellStyle.BackColor = Color.FromArgb(242,246,248);
        return table;
    }
    private static RichTextBox Detail() => new() { ReadOnly = true, Dock = DockStyle.Fill, BorderStyle = BorderStyle.None,
        DetectUrls = false, Font = new Font("Consolas",10), BackColor = Color.White };
    private Control ValuePanel(string title,RichTextBox box)
    {
        var group = new GroupBox { Text = title, Dock = DockStyle.Fill, Padding = new Padding(8) };
        var copy = new Button { Text = Ui.Text("Kopyala", "Copy"), Dock = DockStyle.Right, Width = 72 };
        copy.Click += (_,_) => { if (box.TextLength > 0) Clipboard.SetText(box.Text); };
        group.Controls.Add(box); group.Controls.Add(copy);
        return group;
    }

    private void Compare()
    {
        differences.Clear();
        if (before.SelectedItem is not SnapshotRef a || after.SelectedItem is not SnapshotRef b) return;
        try
        {
            oldSnapshot = SnapshotStore.Load(a.Path);
            newSnapshot = SnapshotStore.Load(b.Path);
            differences = SnapshotDiff.Compare(oldSnapshot,newSnapshot);
            GroupRows();
        }
        catch (Exception ex) when (ex is IOException or System.Text.Json.JsonException or UnauthorizedAccessException)
        {
            devices.Nodes.Clear(); grid.Rows.Clear(); summary.Text = ex.Message;
        }
    }

    private void GroupRows()
    {
        if (oldSnapshot == null || newSnapshot == null) return;
        string kind = filter.Text;
        var rows = differences.Where(d => kind == Ui.Text("Tümü", "All") || Ui.Label(Comparison.Category(d,oldSnapshot,newSnapshot)) == kind).ToList();
        loading = true;
        devices.BeginUpdate();
        devices.Nodes.Clear();
        var root = devices.Nodes.Add(Ui.Text($"Tüm farklar ({rows.Count})", $"All differences ({rows.Count})"));
        root.Tag = rows;
        foreach (var section in rows.GroupBy(d => d.Section))
        {
            var node = root.Nodes.Add($"{Ui.Label(section.Key)} ({section.Count()})");
            node.Tag = section.ToList();
            foreach (var group in section.GroupBy(d => Comparison.Split(d).Group).Where(g => g.Key != section.Key))
            {
                string label = group.Key;
                var source = newSnapshot.Sections.FirstOrDefault(s => s.Name == section.Key);
                if (section.Key == Inventory.Drivers || section.Key == Inventory.Displays)
                    label = source?.Entries.FirstOrDefault(e => e.Key == group.Key + Inventory.Separator + "Ad")?.Value ?? label;
                var child = node.Nodes.Add($"{label} ({group.Count()})");
                child.ToolTipText = group.Key;
                child.Tag = group.ToList();
            }
        }
        devices.ShowNodeToolTips = true;
        root.Expand();
        devices.SelectedNode = root;
        devices.EndUpdate();
        loading = false;
        ShowRows();
        summary.Text = Ui.Text($"{rows.Count} / {differences.Count} fark", $"{rows.Count} / {differences.Count} differences");
    }

    private void ShowRows()
    {
        if (loading) return;
        grid.Rows.Clear();
        if (devices.SelectedNode?.Tag is not List<DiffRow> rows) return;
        foreach (var d in rows)
        {
            string status = d.Status switch { "added" => Ui.Text("Eklendi", "Added"), "removed" => Ui.Text("Kalktı", "Removed"), _ => Ui.Text("Değişti", "Changed") };
            var (group,field) = Comparison.Split(d);
            string label = devices.SelectedNode.Level == 2 ? Ui.Label(field) : $"{Ui.Label(group)} · {Ui.Label(field)}";
            int index = grid.Rows.Add(status,label,d.Old,d.New);
            grid.Rows[index].Tag = d;
        }
        ShowDetails();
    }

    private void ShowDetails()
    {
        var d = grid.CurrentRow?.Tag as DiffRow;
        string a = d?.Old ?? "", b = d?.New ?? "";
        var range = Comparison.Range(a,b);
        Highlight(previous,a,range.Start,range.OldLength);
        Highlight(next,b,range.Start,range.NewLength);
    }
    private static void Highlight(RichTextBox box,string value,int start,int length)
    {
        box.Text = value;
        box.SelectAll(); box.SelectionBackColor = Color.White;
        box.Select(start,length); box.SelectionBackColor = Gold;
        box.Select(0,0);
    }
    private void PaintRange(object? sender, DataGridViewCellPaintingEventArgs e)
    {
        if (e.RowIndex < 0 || e.ColumnIndex is not (2 or 3) || grid.Rows[e.RowIndex].Tag is not DiffRow d || d.Status != "changed") return;
        var range = Comparison.Range(d.Old,d.New);
        string value = e.ColumnIndex == 2 ? d.Old : d.New;
        int length = e.ColumnIndex == 2 ? range.OldLength : range.NewLength;
        if (length == 0 || e.Graphics is null || e.CellStyle?.Font is not Font font) return;
        var flags = TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine;
        int Width(string s) => s.Length == 0 ? 0 : TextRenderer.MeasureText(e.Graphics,s,font,Size.Empty,flags).Width;
        e.PaintBackground(e.ClipBounds,true);
        var bounds = Rectangle.Inflate(e.CellBounds,-3,-2);
        var state = e.Graphics.Save();
        e.Graphics.SetClip(bounds);
        int x = bounds.X;
        int y = bounds.Y + (bounds.Height-font.Height)/2;
        bool selected = grid.Rows[e.RowIndex].Selected;
        foreach (var (fragment,highlight) in new[] { (value[..range.Start],false),(value.Substring(range.Start,length),true),(value[(range.Start+length)..],false) })
        {
            int width = Width(fragment);
            if (highlight) e.Graphics.FillRectangle(Brushes.Wheat,x,y,width,font.Height);
            TextRenderer.DrawText(e.Graphics,fragment,font,new Point(x,y),highlight ? Ink : selected ? Color.White : Ink,flags);
            x += width;
        }
        e.Graphics.Restore(state);
        e.Paint(e.ClipBounds,DataGridViewPaintParts.Border);
        e.Handled = true;
    }
}
