using Tpm2Lib;

namespace HwIdSnapshot;

/// <summary>
/// TPM 2.0 PCR[0..23] değerlerini TBS (Tpm2Lib) üzerinden okur.
/// Salt-okunur; TPM durumunu değiştirmez.
/// </summary>
public static class PcrCollector
{
    public static List<Entry> Collect()
    {
        var entries = new List<Entry>();

        // hasRM: Windows TBS kendi kaynak yönetimini yapar.
        foreach (bool hasRm in new[] { false, true })
        {
            Tpm2Device? device = null;
            Tpm2? tpm = null;
            try
            {
                device = new TbsDevice(hasRm);
                device.Connect();
                tpm = new Tpm2(device, Behavior.Default);

                var sel = new[]
                {
                    new PcrSelection(TpmAlgId.Sha256, Enumerable.Range(0, 24).Select(i => (uint)i), 24)
                };

                uint counter = tpm.PcrRead(sel, out _, out var values);
                entries.Add(new Entry { Key = "PCR Update Counter", Value = counter.ToString() });

                for (int i = 0; i < values.Length; i++)
                {
                    string hex = Convert.ToHexString(values[i].buffer);
                    entries.Add(new Entry { Key = $"PCR[{i}] SHA-256", Value = hex });
                }
                return entries; // başarılı
            }
            catch (Exception ex)
            {
                // ilk deneme başarısızsa diğer hasRM ile tekrar dene
                if (hasRm)
                {
                    entries.Clear();
                    entries.Add(new Entry { Key = "(durum)", Value = "PCR okunamadi: " + ex.GetType().Name + ": " + ex.Message });
                }
            }
            finally
            {
                try { tpm?.Dispose(); } catch { }
                try { device?.Close(); } catch { }
            }
        }

        return entries;
    }
}
