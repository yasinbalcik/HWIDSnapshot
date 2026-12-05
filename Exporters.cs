using System.Text;

namespace HwIdSnapshot;

/// <summary>Snapshot ve diff'leri CSV / HTML'e dönüştürür.</summary>
public static class Exporters
{
    public static string ToCsv(Snapshot snap)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Section,Key,Value");
        foreach (var sec in snap.Sections)
            foreach (var e in sec.Entries)
                sb.AppendLine($"{Csv(sec.Name)},{Csv(e.Key)},{Csv(e.Value)}");
        return sb.ToString();
    }

    public static string DiffToCsv(Snapshot before, Snapshot after)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Status,Section,Key,Old,New");
        foreach (var d in SnapshotDiff.Compare(before, after))
            sb.AppendLine($"{Csv(d.Status)},{Csv(d.Section)},{Csv(d.Key)},{Csv(d.Old)},{Csv(d.New)}");
        return sb.ToString();
    }

    private static string Csv(string s)
    {
        if (s.Contains(',') || s.Contains('"') || s.Contains('\n') || s.Contains('\r'))
            return "\"" + s.Replace("\"", "\"\"") + "\"";
        return s;
    }

    public static string ToHtml(Snapshot snap, string title = "HWID Snapshot")
    {
        var sb = new StringBuilder();
        sb.Append(Head(title));
        sb.Append("<div class='wrap'>");
        sb.Append($"<h1>{H(title)}</h1>");
        sb.Append($"<p class='meta'>Host: <b>{H(snap.Host)}</b> &nbsp;|&nbsp; Tarih: {snap.TakenAt:dd.MM.yyyy HH:mm:ss} &nbsp;|&nbsp; {snap.Sections.Count} bölüm / {snap.EntryCount} değer</p>");

        foreach (var sec in snap.Sections)
        {
            sb.Append($"<table><thead><tr><th colspan='2'>{H(sec.Name)} <span class='cnt'>({sec.Entries.Count})</span></th></tr></thead><tbody>");
            foreach (var e in sec.Entries)
                sb.Append($"<tr><td class='k'>{H(e.Key)}</td><td class='v'>{H(e.Value)}</td></tr>");
            sb.Append("</tbody></table>");
        }
        sb.Append("</div></body></html>");
        return sb.ToString();
    }

    public static string DiffToHtml(Snapshot before, Snapshot after, string title = "HWID Diff")
    {
        var diff = SnapshotDiff.Compare(before, after);
        var sb = new StringBuilder();
        sb.Append(Head(title));
        sb.Append("<div class='wrap'>");
        sb.Append($"<h1>{H(title)}</h1>");
        sb.Append($"<p class='meta'>Önce: {before.TakenAt:dd.MM.yyyy HH:mm:ss} → Sonra: {after.TakenAt:dd.MM.yyyy HH:mm:ss}</p>");

        int changed = diff.Count(d => d.Status == "changed");
        int added = diff.Count(d => d.Status == "added");
        int removed = diff.Count(d => d.Status == "removed");
        sb.Append($"<p class='meta'>Değişti: <b class='c-changed'>{changed}</b> &nbsp; Eklendi: <b class='c-added'>{added}</b> &nbsp; Kalktı: <b class='c-removed'>{removed}</b></p>");

        sb.Append("<table><thead><tr><th>Durum</th><th>Bölüm</th><th>Anahtar</th><th>Değer</th></tr></thead><tbody>");
        foreach (var d in diff)
        {
            string cls = d.Status switch { "changed" => "changed", "added" => "added", _ => "removed" };
            string label = d.Status switch { "changed" => "DEĞİŞTİ", "added" => "EKLENDİ", _ => "KALKTI" };
            sb.Append($"<tr class='{cls}'><td><span class='badge {cls}'>{label}</span></td><td>{H(d.Section)}</td><td>{H(d.Key)}</td><td>{H(d.DisplayValue)}</td></tr>");
        }
        sb.Append("</tbody></table>");
        sb.Append("</div></body></html>");
        return sb.ToString();
    }

    private static string H(string s) => System.Net.WebUtility.HtmlEncode(s);

    private static string Head(string title) => $@"<!DOCTYPE html>
<html lang='tr'><head><meta charset='utf-8'><title>{H(title)}</title>
<style>
  :root {{ --bg:#12141a; --panel:#1a1d26; --bar:#1f2430; --txt:#e6e6e6; --muted:#9aa2b2; --accent:#e8b64c; --line:#2a2f3a; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:var(--bg); color:var(--txt); font-family:'Segoe UI',system-ui,sans-serif; font-size:13px; }}
  .wrap {{ max-width:1150px; margin:0 auto; padding:28px 20px 60px; }}
  h1 {{ color:var(--accent); font-size:22px; margin:0 0 6px; }}
  .meta {{ color:var(--muted); margin:4px 0 18px; }}
  table {{ width:100%; border-collapse:collapse; margin:0 0 18px; background:var(--panel); border:1px solid var(--line); border-radius:8px; overflow:hidden; }}
  th {{ background:var(--bar); color:var(--accent); text-align:left; padding:9px 12px; font-size:12px; letter-spacing:.4px; }}
  td {{ padding:7px 12px; border-top:1px solid var(--line); vertical-align:top; }}
  td.k {{ color:#c9d1e0; width:38%; }}
  td.v {{ font-family:'Consolas',monospace; font-size:12px; word-break:break-all; }}
  .cnt {{ color:var(--muted); float:right; font-weight:400; }}
  tr.changed td {{ background:#4a3c1a; color:#ffd479; }}
  tr.added td {{ background:#173d1f; color:#7ddb8a; }}
  tr.removed td {{ background:#3d1717; color:#ff8a8a; }}
  .badge {{ padding:2px 7px; border-radius:6px; font-size:11px; font-weight:700; }}
  .badge.changed {{ background:#6b551f; color:#ffe3a3; }}
  .badge.added {{ background:#1f5a2c; color:#b7f5c1; }}
  .badge.removed {{ background:#5a1f1f; color:#ffc0c0; }}
  .c-changed {{ color:#ffd479; }} .c-added {{ color:#7ddb8a; }} .c-removed {{ color:#ff8a8a; }}
</style></head><body>";
}
