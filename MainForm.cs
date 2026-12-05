using System.Diagnostics;
using System.Security.Principal;

namespace HwIdSnapshot;

public class MainForm : Form
{
    // Tema
    private static readonly Color Bg = Color.FromArgb(0x12, 0x14, 0x1A);
    private static readonly Color PanelBg = Color.FromArgb(0x1A, 0x1D, 0x26);
    private static readonly Color BarBg = Color.FromArgb(0x1F, 0x24, 0x30);
    private static readonly Color Accent = Color.FromArgb(0xE8, 0xB6, 0x4C);
    private static readonly Color Txt = Color.FromArgb(0xE6, 0xE6, 0xE6);
    private static readonly Color Muted = Color.FromArgb(0x9A, 0xA2, 0xB2);

    private readonly ListView _list = new();
    private readonly DataGridView _grid = new();
    private readonly Label _status = new();
    private readonly Label _mode = new();
    private readonly TextBox _condition = new() { Width = 150, PlaceholderText = Ui.Text("Koşul / bilinen seed", "Condition / known seed") };
    private readonly NumericUpDown _trial = new() { Width = 60, Maximum = 100000, Minimum = 0 };
    private bool _capturing;
    private System.Windows.Forms.Timer? _watchTimer;
    private Snapshot? _lastWatchSnap;
    private bool _watching;
    private Button? _watchBtn;

    internal bool ReloadLanguage { get; private set; }
    internal string Condition => _condition.Text;
    internal decimal Trial => _trial.Value;

    public MainForm(string condition = "", decimal trial = 0)
    {
        Text = Ui.Text("HWID Snapshot  —  Donanım ve sistem envanteri", "HWID Snapshot  —  Hardware and system inventory");
        Width = 1180;
        Height = 760;
        MinimumSize = new Size(900, 560);
        BackColor = Bg;
        ForeColor = Txt;
        Font = new Font("Segoe UI", 9.5f);
        StartPosition = FormStartPosition.CenterScreen;

        _condition.Text = condition;
        _trial.Value = trial;
        BuildLayout();
        RefreshList();
        SetStatus(Ui.Text("Hazir. 'Snapshot Al' ile mevcut donanim kimliklerini kaydet.", "Ready. Choose Capture to record the current inventory."));
    }

    // ---------------- Arayüz kurulumu ----------------

    private void BuildLayout()
    {
        // Üst bar
        var top = new Panel { Dock = DockStyle.Top, Height = 56, BackColor = Bg, Padding = new Padding(16, 12, 16, 8) };
        Controls.Add(top);

        var title = new Label
        {
            Text = "HWID Snapshot",
            Font = new Font("Segoe UI Semibold", 15f),
            ForeColor = Accent,
            AutoSize = true,
            Location = new Point(16, 14)
        };
        var subtitle = new Label
        {
            Text = Ui.Text("Donanım ve Windows yapılandırması", "Hardware and Windows configuration"),
            Font = new Font("Segoe UI", 8.5f),
            ForeColor = Muted,
            AutoSize = true,
            Location = new Point(18, 40)
        };
        top.Controls.Add(title);
        top.Controls.Add(subtitle);

        // Butonlar (sağa yaslı yerleşim için FlowLayoutPanel sağdan)
        var flow = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = true,
            Padding = new Padding(10, 4, 10, 8),
            BackColor = Bg
        };
        Controls.Add(flow);
        flow.BringToFront();

        var btnSnap = MakeButton(Ui.Text("📸  Snapshot Al", "📸  Capture"), Accent, Color.FromArgb(0x1A, 0x1D, 0x26));
        btnSnap.Click += (_, _) => TakeSnapshot();
        var btnCompare = MakeButton(Ui.Text("🔍  Karşılaştır", "🔍  Compare"), PanelBg, Txt);
        btnCompare.Click += (_, _) => CompareSelected();
        var btnDelete = MakeButton(Ui.Text("🗑  Sil", "🗑  Delete"), PanelBg, Txt);
        btnDelete.Click += (_, _) => DeleteSelected();
        var btnFolder = MakeButton(Ui.Text("📂  Klasör", "📂  Folder"), PanelBg, Txt);
        btnFolder.Click += (_, _) => OpenFolder();
        var btnRefresh = MakeButton(Ui.Text("↻  Yenile", "↻  Refresh"), PanelBg, Txt);
        btnRefresh.Click += (_, _) => RefreshList();
        var btnCsv = MakeButton("📄  CSV", PanelBg, Txt);
        btnCsv.Click += (_, _) => ExportCsv();
        var btnHtml = MakeButton("🌐  HTML", PanelBg, Txt);
        btnHtml.Click += (_, _) => ExportHtml();
        var btnWatch = MakeButton(Ui.Text("⏱  İzle", "⏱  Watch"), PanelBg, Txt);
        btnWatch.Click += (_, _) => ToggleWatch();
        _watchBtn = btnWatch;
        var btnAdmin = MakeButton(IsAdmin() ? Ui.Text("🛡  Yönetici (aktif)", "🛡  Administrator") : Ui.Text("🛡  Yönetici olarak başlat", "🛡  Run as administrator"), PanelBg, Txt);
        btnAdmin.Click += (_, _) => RelaunchAsAdmin();
        if (IsAdmin()) btnAdmin.Enabled = false;

        flow.Controls.Add(btnSnap);
        flow.Controls.Add(btnCompare);
        var btnTrials = MakeButton(Ui.Text("Deney sonuçları", "Experiment results"),PanelBg,Txt);
        btnTrials.Click += (_,_) => OpenComparison(true);
        flow.Controls.Add(btnTrials);
        flow.Controls.Add(btnDelete);
        flow.Controls.Add(btnFolder);
        flow.Controls.Add(btnRefresh);
        flow.Controls.Add(btnCsv);
        flow.Controls.Add(btnHtml);
        flow.Controls.Add(btnWatch);
        flow.Controls.Add(btnAdmin);
        var tags = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(10,3,10,4), BackColor = PanelBg };
        tags.Controls.AddRange([ComparisonForm.Caption(Ui.Text("Deney koşulu", "Experiment condition")), _condition, ComparisonForm.Caption(Ui.Text("Tekrar (0 = boş)", "Trial (0 = none)")), _trial]);
        var language = new ComboBox { Width = 100, DropDownStyle = ComboBoxStyle.DropDownList };
        language.Items.AddRange(["Türkçe", "English"]);
        language.SelectedIndex = Ui.English ? 1 : 0;
        language.SelectionChangeCommitted += (_, _) =>
        {
            if ((language.SelectedIndex == 1) == Ui.English) return;
            if (_watching || _capturing)
            {
                language.SelectedIndex = Ui.English ? 1 : 0;
                SetStatus(Ui.Text("Dil değiştirmek için taramanın bitmesini bekle veya izlemeyi durdur.",
                    "To change language, wait for capture to finish or stop watch mode."));
                return;
            }
            try
            {
                Ui.Save(language.SelectedIndex == 1);
                ReloadLanguage = true;
                Close();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                language.SelectedIndex = Ui.English ? 1 : 0;
                SetStatus(ex.Message);
            }
        };
        tags.Controls.AddRange([ComparisonForm.Caption("Dil / Language"),language]);
        Controls.Add(tags);
        tags.BringToFront();

        // Alt durum barı
        var bottom = new Panel { Dock = DockStyle.Bottom, Height = 34, BackColor = PanelBg, Padding = new Padding(16, 0, 16, 0) };
        Controls.Add(bottom);
        _status.Dock = DockStyle.Left;
        _status.TextAlign = ContentAlignment.MiddleLeft;
        _status.ForeColor = Muted;
        _status.AutoSize = false;
        _status.Width = 720;
        bottom.Controls.Add(_status);

        _mode.Dock = DockStyle.Right;
        _mode.TextAlign = ContentAlignment.MiddleRight;
        _mode.ForeColor = Accent;
        _mode.AutoSize = false;
        _mode.Width = 400;
        bottom.Controls.Add(_mode);

        // Split: sol liste / sağ grid
        var split = new SplitContainer
        {
            Dock = DockStyle.Fill,
            BackColor = Bg,
            SplitterWidth = 6
        };
        Controls.Add(split);
        split.BringToFront();

        // Boyutlar ancak yerleşimden sonra geçerli olduğu için Load'da ayarla.
        Load += (_, _) =>
        {
            try
            {
                split.Panel1MinSize = 260;
                split.Panel2MinSize = 400;
                split.SplitterDistance = Math.Max(260, Math.Min(340, split.Width - 400));
                split.FixedPanel = FixedPanel.Panel1;
            }
            catch { /* küçük pencerede sınır ihlali olursa varsayılan kalsın */ }
        };

        BuildList(split.Panel1);
        BuildGrid(split.Panel2);
    }

    private void BuildList(Control parent)
    {
        var header = new Label
        {
            Text = Ui.Text("KAYITLAR  ·  Ctrl ile çoklu seçim", "RECORDS  ·  Ctrl to select multiple"),
            Dock = DockStyle.Top,
            Height = 28,
            ForeColor = Muted,
            Font = new Font("Segoe UI Semibold", 8f),
            TextAlign = ContentAlignment.MiddleLeft,
            Padding = new Padding(8, 0, 0, 0),
            BackColor = LayerColor
        };
        parent.Controls.Add(header);

        _list.Dock = DockStyle.Fill;
        _list.View = View.Details;
        _list.FullRowSelect = true;
        _list.MultiSelect = true;
        _list.HideSelection = false;
        _list.BackColor = PanelBg;
        _list.ForeColor = Txt;
        _list.BorderStyle = BorderStyle.None;
        _list.Font = new Font("Segoe UI", 9f);
        _list.Columns.Add(Ui.Text("Zaman", "Time"), 150);
        _list.Columns.Add("Host", 150);
        _list.SelectedIndexChanged += (_, _) =>
        {
            if (_list.SelectedItems.Count == 1)
                ShowSnapshot(_list.SelectedItems[0].Tag as SnapshotRef);
        };
        _list.DoubleClick += (_, _) => CompareSelected();
        parent.Controls.Add(_list);
        _list.BringToFront();
    }

    private static Color LayerColor => Color.FromArgb(0x14, 0x17, 0x1E);

    private void BuildGrid(Control parent)
    {
        var header = new Label
        {
            Text = Ui.Text("ENVANTER VE KARŞILAŞTIRMA", "INVENTORY AND COMPARISON"),
            Dock = DockStyle.Top,
            Height = 28,
            ForeColor = Muted,
            Font = new Font("Segoe UI Semibold", 8f),
            TextAlign = ContentAlignment.MiddleLeft,
            Padding = new Padding(8, 0, 0, 0),
            BackColor = LayerColor
        };
        parent.Controls.Add(header);

        _grid.Dock = DockStyle.Fill;
        _grid.BackgroundColor = Bg;
        _grid.BorderStyle = BorderStyle.None;
        _grid.GridColor = Color.FromArgb(0x2A, 0x2F, 0x3A);
        _grid.RowHeadersVisible = false;
        _grid.AllowUserToAddRows = false;
        _grid.AllowUserToDeleteRows = false;
        _grid.ReadOnly = true;
        _grid.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
        _grid.MultiSelect = false;
        _grid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
        _grid.EnableHeadersVisualStyles = false;
        _grid.ColumnHeadersHeight = 30;
        _grid.ColumnHeadersDefaultCellStyle.BackColor = BarBg;
        _grid.ColumnHeadersDefaultCellStyle.ForeColor = Accent;
        _grid.ColumnHeadersDefaultCellStyle.Font = new Font("Segoe UI Semibold", 9f);
        _grid.ColumnHeadersDefaultCellStyle.SelectionBackColor = BarBg;
        _grid.DefaultCellStyle.BackColor = Color.FromArgb(0x16, 0x19, 0x20);
        _grid.DefaultCellStyle.ForeColor = Txt;
        _grid.DefaultCellStyle.SelectionBackColor = Color.FromArgb(0x2B, 0x32, 0x42);
        _grid.DefaultCellStyle.SelectionForeColor = Color.White;
        _grid.DefaultCellStyle.Padding = new Padding(4, 2, 4, 2);
        _grid.AlternatingRowsDefaultCellStyle.BackColor = Color.FromArgb(0x13, 0x16, 0x1D);

        _grid.Columns.Add(NewCol(Ui.Text("Durum", "Status"), 16));
        _grid.Columns.Add(NewCol(Ui.Text("Bölüm", "Section"), 26));
        _grid.Columns.Add(NewCol(Ui.Text("Anahtar", "Key"), 30));
        _grid.Columns.Add(NewCol(Ui.Text("Değer", "Value"), 44));

        _grid.Columns.Add(NewCol(Ui.Text("Sonra", "After"), 44));
        SetComparisonColumns(false);
        parent.Controls.Add(_grid);
        _grid.BringToFront();
    }

    private static DataGridViewTextBoxColumn NewCol(string name, int weight)
    {
        return new DataGridViewTextBoxColumn
        {
            HeaderText = name,
            Name = name,
            FillWeight = weight,
            SortMode = DataGridViewColumnSortMode.NotSortable,
            ReadOnly = true
        };
    }

    private static Button MakeButton(string text, Color back, Color fore)
    {
        return new Button
        {
            Text = text,
            AutoSize = true,
            Height = 38,
            Margin = new Padding(6, 0, 0, 0),
            Padding = new Padding(10, 0, 10, 0),
            FlatStyle = FlatStyle.Flat,
            BackColor = back,
            ForeColor = fore,
            Font = new Font("Segoe UI Semibold", 9f),
            Cursor = Cursors.Hand
        }.WithBorder(Color.FromArgb(0x2E, 0x34, 0x42));
    }

    // ---------------- Eylemler ----------------

    private async void TakeSnapshot()
    {
        if (_capturing) return;
        _capturing = true;
        try
        {
            Cursor = Cursors.WaitCursor;
            SetStatus(Ui.Text("Kimlikler toplaniyor... (birkac saniye surebilir)", "Capturing inventory…"));

            string condition = _condition.Text.Trim();
            int? trial = _trial.Value == 0 ? null : (int)_trial.Value;
            var snap = await Task.Run(() => Snapshot.Capture());
            snap.Condition = condition;
            snap.Trial = trial;
            string path = SnapshotStore.Save(snap);

            RefreshList();
            SelectByPath(path);
            ShowSnapshot(SnapshotStore.List().FirstOrDefault(r => r.Path == path));
            SetStatus(Ui.Text($"Snapshot kaydedildi: {snap.Sections.Count} bölüm, {snap.EntryCount} deger.", $"Snapshot saved: {snap.Sections.Count} sections, {snap.EntryCount} entries."));
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, Ui.Text("Snapshot alinamadi:\n", "Capture failed:\n") + ex.Message, Ui.Text("Hata", "Error"), MessageBoxButtons.OK, MessageBoxIcon.Error);
            SetStatus(Ui.Text("Hata: ", "Error: ") + ex.Message);
        }
        finally
        {
            Cursor = Cursors.Default;
            _capturing = false;
        }
    }

    private void RefreshList()
    {
        _list.BeginUpdate();
        _list.Items.Clear();
        foreach (var r in SnapshotStore.List())
        {
            var item = new ListViewItem(r.TakenAt.ToString("dd.MM.yyyy HH:mm:ss")) { Tag = r };
            item.SubItems.Add(r.Host);
            _list.Items.Add(item);
        }
        _list.EndUpdate();
    }

    private void SelectByPath(string path)
    {
        _list.SelectedItems.Clear();
        foreach (ListViewItem item in _list.Items)
        {
            if (item.Tag is SnapshotRef r && r.Path == path)
            {
                item.Selected = true;
                item.Focused = true;
                item.EnsureVisible();
                break;
            }
        }
    }

    private void ShowSnapshot(SnapshotRef? r)
    {
        if (r is null) return;
        try
        {
            var snap = SnapshotStore.Load(r.Path);
            _grid.Rows.Clear();
            SetComparisonColumns(false);
            foreach (var sec in snap.Sections)
                foreach (var e in sec.Entries)
                    _grid.Rows.Add("", Ui.Label(sec.Name), Ui.Label(e.Key), e.Value);

            if (snap.Schema > 0)
            {
                _grid.Rows.Add("",Ui.Label(Comparison.Coverage),Ui.Text("Sürüm / şema", "Version / schema"),$"{snap.AppVersion} / {snap.Schema}");
                _grid.Rows.Add("",Ui.Label(Comparison.Coverage),Ui.Text("Yönetici", "Administrator"),snap.Elevated == true ? Ui.Text("Evet", "Yes") : Ui.Text("Hayır", "No"));
                foreach (var (section, result) in snap.Scans)
                    _grid.Rows.Add("",Ui.Label(Comparison.Coverage),Ui.Label(section),$"{Ui.Label(result.Status)} · {result.Count} {Ui.Text("satır","rows")} · {result.Milliseconds} ms");
                if (snap.Condition.Length > 0 || snap.Trial.HasValue)
                    _grid.Rows.Add("",Ui.Text("Deney", "Experiment"),Ui.Text("Koşul / tekrar", "Condition / trial"),$"{snap.Condition} / {snap.Trial}");
            }
            _mode.Text = Ui.Text($"Fotoğraf: {snap.TakenAt:dd.MM.yyyy HH:mm:ss}", $"Snapshot: {snap.TakenAt:yyyy-MM-dd HH:mm:ss}");
            SetStatus(Ui.Text($"{snap.Sections.Count} bölüm, {snap.EntryCount} deger gösteriliyor.", $"Showing {snap.Sections.Count} sections and {snap.EntryCount} entries."));
        }
        catch (Exception ex)
        {
            SetStatus(Ui.Text("Okunamadi: ", "Could not read: ") + ex.Message);
        }
    }

    private void SetComparisonColumns(bool comparing)
    {
        _grid.Columns[0].Visible = comparing;
        _grid.Columns[3].HeaderText = comparing ? Ui.Text("Önce", "Before") : Ui.Text("Değer", "Value");
        _grid.Columns[4].HeaderText = Ui.Text("Sonra", "After");
        _grid.Columns[4].Visible = comparing;
    }

    private void ShowHistory(List<SnapshotRef> ordered)
    {
        var history = ordered.Select(r => SnapshotDiff.GroupValues(SnapshotStore.Load(r.Path))).ToList();
        _grid.Rows.Clear();
        SetComparisonColumns(true);
        _grid.Columns[3].HeaderText = Ui.Text("Gözlem", "Observations");
        _grid.Columns[4].HeaderText = Ui.Text("Alan geçmişi", "Field history");
        foreach (var key in history.SelectMany(record => record.Keys).Distinct()
                     .OrderBy(k => k.Section, StringComparer.Ordinal).ThenBy(k => k.Key, StringComparer.Ordinal))
        {
            var distinct = new List<string[]>();
            int observed = 0;
            var sequence = new List<string>();
            foreach (var record in history)
            {
                if (!record.TryGetValue(key, out var values))
                {
                    sequence.Add("–");
                    continue;
                }
                observed++;
                int index = distinct.FindIndex(previous => previous.SequenceEqual(values));
                if (index < 0) { index = distinct.Count; distinct.Add(values); }
                sequence.Add((index + 1).ToString());
            }
            if (distinct.Count == 1 && observed == history.Count) continue;
            string pattern = observed < history.Count ? Ui.Text("Eksik kayıt", "Missing observation")
                : distinct.Count == observed ? Ui.Text("Her seferinde farklı", "Different every time") : Ui.Text("Tekrar var", "Repeated value");
            _grid.Rows.Add(pattern, Ui.Label(key.Section), Ui.Label(key.Key), $"{observed}/{history.Count}", string.Join(" → ", sequence));
        }
        _mode.Text = Ui.Text($"{ordered.Count} kayıt · {ordered.Select(r => r.Host).Distinct().Count()} bilgisayar adı", $"{ordered.Count} records · {ordered.Select(r => r.Host).Distinct().Count()} host names");
        SetStatus(Ui.Text("Aynı sayı aynı değeri, çizgi eksik alanı gösterir. Seed veya rastgelelik bu gözlemlerden belirlenemez.", "Equal numbers indicate equal values. A dash means missing. These observations cannot establish seed use or randomness."));
    }

    private void CompareSelected()
    {
        var selected = _list.SelectedItems.Cast<ListViewItem>()
            .Select(i => i.Tag as SnapshotRef)
            .Where(r => r is not null)
            .Cast<SnapshotRef>()
            .ToList();

        if (selected.Count > 2)
        {
            ShowHistory(selected.OrderBy(r => r.TakenAt).ToList());
            return;
        }
        OpenComparison(false,selected);
    }

    private void OpenComparison(bool experiments,List<SnapshotRef>? selected = null)
    {
        var records = SnapshotStore.List();
        if (records.Count == 0) { SetStatus(Ui.Text("Önce bir snapshot al.", "Capture a snapshot first.")); return; }
        var ordered = selected?.OrderBy(r => r.TakenAt).ToList();
        var first = ordered?.Count == 2 ? ordered[0] : null;
        using var form = new ComparisonForm(records,first,ordered?.LastOrDefault(),experiments);
        form.ShowDialog(this);
    }

    private void DeleteSelected()
    {
        var selected = _list.SelectedItems.Cast<ListViewItem>().ToList();
        if (selected.Count == 0)
        {
            SetStatus(Ui.Text("Silmek için bir snapshot seç.", "Select a snapshot to delete."));
            return;
        }

        if (MessageBox.Show(this, Ui.Text($"{selected.Count} snapshot silinsin mi?", $"Delete {selected.Count} snapshot(s)?"), Ui.Text("Sil", "Delete"),
                MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
            return;

        foreach (var item in selected)
            if (item.Tag is SnapshotRef r)
                SnapshotStore.Delete(r.Path);

        RefreshList();
        _grid.Rows.Clear();
        SetStatus(Ui.Text($"{selected.Count} snapshot silindi.", $"Deleted {selected.Count} snapshot(s)."));
    }

    private void OpenFolder()
    {
        try { Process.Start(new ProcessStartInfo("explorer.exe", $"\"{SnapshotStore.Folder}\"") { UseShellExecute = true }); }
        catch (Exception ex) { SetStatus(Ui.Text("Klasör açilamadi: ", "Could not open folder: ") + ex.Message); }
    }

    // ---------------- Export / İzleme ----------------

    private SnapshotRef? CurrentRef()
    {
        var sel = _list.SelectedItems.Cast<ListViewItem>()
            .Select(i => i.Tag as SnapshotRef)
            .FirstOrDefault(r => r is not null);
        return sel ?? SnapshotStore.List().FirstOrDefault();
    }

    private void ExportCsv()
    {
        var r = CurrentRef();
        if (r is null) { SetStatus(Ui.Text("Önce bir snapshot al.", "Capture a snapshot first.")); return; }

        using var dlg = new SaveFileDialog
        {
            Filter = "CSV|*.csv",
            FileName = $"hwid_{DateTime.Now:yyyyMMdd_HHmmss}.csv"
        };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;

        try
        {
            var snap = SnapshotStore.Load(r.Path);
            File.WriteAllText(dlg.FileName, Exporters.ToCsv(snap), new System.Text.UTF8Encoding(true));
            SetStatus(Ui.Text("CSV yazildi: ", "Saved CSV: ") + dlg.FileName);
        }
        catch (Exception ex) { MessageBox.Show(this, Ui.Text("CSV yazilamadi:\n", "Could not save CSV:\n") + ex.Message, Ui.Text("Hata", "Error"), MessageBoxButtons.OK, MessageBoxIcon.Error); }
    }

    private void ExportHtml()
    {
        var r = CurrentRef();
        if (r is null) { SetStatus(Ui.Text("Önce bir snapshot al.", "Capture a snapshot first.")); return; }

        using var dlg = new SaveFileDialog
        {
            Filter = "HTML|*.html",
            FileName = $"hwid_{DateTime.Now:yyyyMMdd_HHmmss}.html"
        };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;

        try
        {
            var snap = SnapshotStore.Load(r.Path);
            File.WriteAllText(dlg.FileName, Exporters.ToHtml(snap, "HWID Snapshot - " + snap.Host), System.Text.Encoding.UTF8);
            SetStatus(Ui.Text("HTML yazildi: ", "Saved HTML: ") + dlg.FileName);
            try { Process.Start(new ProcessStartInfo(dlg.FileName) { UseShellExecute = true }); } catch { }
        }
        catch (Exception ex) { MessageBox.Show(this, Ui.Text("HTML yazilamadi:\n", "Could not save HTML:\n") + ex.Message, Ui.Text("Hata", "Error"), MessageBoxButtons.OK, MessageBoxIcon.Error); }
    }

    private void ToggleWatch()
    {
        if (!_watching)
        {
            _watchTimer = new System.Windows.Forms.Timer { Interval = 60_000 };
            _watchTimer.Tick += async (_, _) => await WatchTickAsync();
            _watchTimer.Start();
            _watching = true;
            _lastWatchSnap = CurrentRef() is { } r ? TryLoad(r) : null;
            if (_watchBtn is not null) _watchBtn.Text = Ui.Text("⏹  Durdur", "⏹  Stop");
            SetStatus(Ui.Text("İzleme açik: her 60 sn snapshot alinip değişiklik kontrol edilecek.", "Watching. A snapshot is captured and compared every 60 seconds."));
        }
        else
        {
            _watchTimer?.Stop();
            _watchTimer?.Dispose();
            _watchTimer = null;
            _watching = false;
            if (_watchBtn is not null) _watchBtn.Text = Ui.Text("⏱  İzle", "⏱  Watch");
            SetStatus(Ui.Text("İzleme durduruldu.", "Watch stopped."));
        }
    }

    private static Snapshot? TryLoad(SnapshotRef r)
    {
        try { return SnapshotStore.Load(r.Path); } catch { return null; }
    }

    private async Task WatchTickAsync()
    {
        if (_capturing) return;
        _capturing = true;
        try
        {
            string condition = _condition.Text.Trim();
            int? trial = _trial.Value == 0 ? null : (int)_trial.Value;
            var snap = await Task.Run(() => Snapshot.Capture());
            snap.Condition = condition;
            snap.Trial = trial;
            string path = SnapshotStore.Save(snap);
            RefreshList();

            if (_lastWatchSnap is not null)
            {
                var diff = SnapshotDiff.Compare(_lastWatchSnap, snap);
                if (diff.Count > 0)
                {
                    SetStatus(Ui.Text($"🔔 İzleme: {diff.Count} değişiklik tespit edildi ({DateTime.Now:HH:mm:ss})", $"🔔 Watch: {diff.Count} changes ({DateTime.Now:HH:mm:ss})"));
                    _mode.Text = Ui.Text("İzleme — değişiklik var!", "Watch — changes detected");
                }
                else
                {
                    SetStatus(Ui.Text($"İzleme: değişiklik yok ({DateTime.Now:HH:mm:ss})", $"Watch: no changes ({DateTime.Now:HH:mm:ss})"));
                }
            }
            else
            {
                SetStatus(Ui.Text($"İzleme: ilk kayit alindi ({DateTime.Now:HH:mm:ss})", $"Watch: first snapshot ({DateTime.Now:HH:mm:ss})"));
            }
            _lastWatchSnap = snap;
        }
        catch (Exception ex)
        {
            SetStatus(Ui.Text("İzleme hatasi: ", "Watch error: ") + ex.Message);
        }
        finally
        {
            _capturing = false;
        }
    }

    private static bool IsAdmin()
    {
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    private void RelaunchAsAdmin()
    {
        if (IsAdmin())
        {
            SetStatus(Ui.Text("Zaten yönetici olarak çalisiyor.", "Already running as administrator."));
            return;
        }
        try
        {
            var info = new ProcessStartInfo
            {
                FileName = Environment.ProcessPath ?? Application.ExecutablePath,
                UseShellExecute = true,
                Verb = "runas" // UAC yükseltme
            };
            Process.Start(info);
            Close();
        }
        catch (Exception ex)
        {
            SetStatus(Ui.Text("Yükseltme iptal edildi: ", "Elevation cancelled: ") + ex.Message);
        }
    }

    private void SetStatus(string text) => _status.Text = text;
}

internal static class ButtonExtensions
{
    public static Button WithBorder(this Button b, Color color)
    {
        b.FlatAppearance.BorderColor = color;
        b.FlatAppearance.BorderSize = 1;
        b.FlatAppearance.MouseOverBackColor = ControlPaint.Light(b.BackColor, 0.15f);
        return b;
    }
}
