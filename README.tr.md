# HWID Snapshot — Salt-Okunur Donanım Kimliği Envanteri

Bu araç **hiçbir donanım kimliğini değiştirmez.** Sadece sistemdeki mevcut
kimlikleri okur, zaman damgalı olarak kaydeder, arayüzde gösterir ve iki farklı
ana ait kaydı **karşılaştırıp neyin değiştiğini** gösterir.

Amaç: "Bir sistem/kurulum bu makinede neyi değiştirmiş?" sorusunu cevaplamak ve
kendi sistemini buna göre tasarlamak için güvenli bir **önce/sonra** zemin sağlamak.

[English](README.md) · [Windows x64 sürümünü indir](https://github.com/yasinbalcik/HWIDSnapshot/releases/latest)

## Hızlı başlangıç

1. Sürüm sayfasından `HWIDSnapshot.exe` dosyasını indirip çalıştır. Windows x64 paketi .NET çalışma zamanını içerir.
2. **Dil / Language** menüsünden **Türkçe** veya **English** seç. Tercih sonraki açılışta da kullanılır.
3. **Snapshot Al** ile bir kayıt oluştur. Değişiklikten sonra ikinci kaydı alıp **Karşılaştır** düğmesini kullan.

JSON kayıtları seri numaralarını, ağ ve hesap kimliklerini ve donanımın sunduğu OEM lisans bilgilerini içerebilir. Rapor paylaşırken içeriğini kontrol et.

## Ne toplar?

| Bölüm | İçerik |
|---|---|
| Sistem | Hostname, kullanıcı, OS/build, ProductId, MachineGuid, **Secure Boot durumu**, TPM servisi |
| SMBIOS (Ham Tablo) | `GetSystemFirmwareTable(RSMB)` ile parse edilen gerçek **System UUID**, System/Baseboard/Chassis serial, BIOS bilgileri, bellek seri no |
| BIOS / Anakart (Registry) | `HKLM\HARDWARE\DESCRIPTION\System\BIOS` altındaki tüm alanlar |
| İşlemci | CPU adı, vendor, identifier, MHz |
| GPU | Kayıtlı ekran adaptörleri |
| Diskler (Fiziksel) | `DeviceIoControl` ile **gerçek disk model + seri no + revizyon** |
| Birimler (Volume) | Sürücü başına **volume serial**, etiket, dosya sistemi |
| Ağ (MAC) | Ethernet/WiFi arayüzlerin **MAC adresleri** |
| **Machine SID** | LSA üzerinden **yerel makine SID** (`S-1-5-21-...`) + domain adı |
| **TPM 2.0** | SpecVersion, üretici, firmware sürümü, TBS sürüm/arayüz tipi, owner durumu (WMI + registry fallback) |
| **RAM Modülleri** | Her modülün **seri no**, part number, üretici, kapasite, hız, slot |
| **Monitörler** | EDID üzerinden **monitör seri no**, üretici, ürün kodu, üretim yılı/haftası |
| **WMI Sistem Kimliği** | ComputerSystemProduct UUID, BIOS/BaseBoard seri, **CPU ProcessorId**, domain/workgroup |
| **Disk / NIC PnP** | Disk **PnPDeviceID**, firmware, arayüz tipi; NIC PnP kimlikleri; **volume GUID'leri** |

Yani bir HWID spoofer'ın tipik olarak dokunduğu alanların tamamı (UUID, serial,
disk, MAC, MachineSID, TPM, RAM, monitör) burada **okunur ve kayıt altına alınır**
— değiştirilmez.

## Derin katman (Tier 1 + Tier 2)

Bunlar ek olarak toplanır (çıktıda ayrı bölümler):

| Bölüm | İçerik | Yönetici |
|---|---|---|
| SMBIOS (Tum Tipler) | Tüm SMBIOS yapıları (Type 0,1,2,3,10,11,12,16,17,18,19,32,44…) + **tam tablo SHA-256** | Hayır |
| ACPI Tablolari | Her ACPI tablosunun SHA-256'sı (FACP, APIC, SSDT, MCFG, IVRS, BGRT…), **MSDM OEM key**, ACPI set hash | Hayır |
| Storage Identify | **NVMe Identify Controller** (gerçek serial, model, firmware, IEEE OUI, VID); ATA IDENTIFY | Kısmen |
| Disk / Partition GUID | GPT **Disk GUID** + her partition **Type/Partition GUID**; MBR **disk signature** | **Evet** |
| PCI Agaci | Tüm PCI cihazları: `VEN_/DEV_/SUBSYS_/REV_` + ad | Hayır |
| USB Agaci | Tüm USB cihazları + **USB seri numaraları** | Hayır |
| Ag Derin (GUID/MAC) | NIC **adapter GUID**, **PermanentAddress** (kalıcı MAC) | Hayır |
| Platform Kimlikleri | **HW Profile GUID**, **SusClientId**, **SQM MachineId**, DigitalProductId hash, OS SerialNumber | Hayır |
| UEFI / Secure Boot | **PK/KEK/db/dbx** hash'leri, **BootOrder/BootCurrent/BootNext**, Hypervisor durumu | **Evet** |
| TPM EK | **EK sertifika thumbprint + subject** (`Get-TpmEndorsementKeyInfo`), Get-Tpm alanları | **Evet** |
| CPU Derin | ProcessorId, Family/Stepping/Revision, çekirdek/thread, cache, **microcode revision** | Hayır |
| Monitor EDID | Her monitörün **ham EDID SHA-256**, üretici, product code, üretim yılı, seri string | Hayır |
| MountedDevices | Sürücü ↔ volume GUID eşlemesi, DMIO GUID, MBR signature/offset | Kısmen |

> **Yönetici** sütunundaki alanlar "🛡 Yönetici" düğmesiyle (UAC) yeniden başlatılınca
> dolar. Yönetici olmadan da geri kalan her şey toplanır.

## Batch 3 — en derin katman

| Bölüm | İçerik | Yönetici |
|---|---|---|
| Storage Derin | **Disk ID (NAA/WWN/T10/SCSI Name)**, **NVMe NGUID + EUI64 + NSID listesi**, **NVMe SMART/Health** (sıcaklık, saat, yazılan TB, hata) | Hayır |
| Registry Enum Agaci | `Enum\SCSI/HDAUDIO/STORAGE\Volume/SWD/ROOT/DISPLAY/ACPI/HID` instance ID'leri, `Disk\Enum`, `partmgr\Enum`, `SystemInformation`, `DEVICEMAP\Scsi/VIDEO` | Hayır |
| PnP HardwareID | PCI/USB/HDAUDIO cihazlarının **HardwareID** listesi (`VEN_/DEV_/SUBSYS/REV`) | Hayır |
| Ag Ek | Adapter başına **DHCP ClientID/IP**, **IPv6 (EUI-64)**, NetCfgInstanceId, **MAC override (spoof) tespiti** | Hayır |
| GPU Derin | GPU **PNP/SUBSYS**, driver sürüm/tarih, VRAM, VideoProcessor, mod, durum | Hayır |
| Pil / Yazici / HID | **Pil seri/üretici/kimya**, yazıcı port/PNP, **HID seri numaraları** | Hayır |
| Boot / UEFI Ek | SystemBootDevice/FirmwareBootDevice, **UEFI SetupMode/CustomMode/VendorKeys/OsIndications**, **BCD boot entry GUID** | Kısmen |
| Lisans / Hesap | **SoftwareLicensingProduct** (PartialKey, kanal, durum), **AzureAD/Intune DeviceID**, LastBootUpTime | Kısmen |
| TPM Ek Derin | **EK sertifika public key SHA-256**, subject, geçerlilik tarihleri, TpmEnabled/Locked/AuthLevel | Evet |
| TPM PCR | **PCR[0..23] SHA-256** değerleri (TBS + Tpm2Lib/TSS.MSR) | **Evet** (TBS erişimi) |
| Suruculer | **Yüklü imzalı sürücüler** (ad, sürüm, sağlayıcı, sınıf, INF) | Hayır |

Alan sayısı donanım, erişim düzeyi ve toplayıcı sürümüne göre değişir. Sistem bölümünde saat dilimi, kullanıcı bölgesi ve arayüz dili, sabit birimlerde de toplam kapasite (bayt) kaydedilir.

## Çalıştırma

```powershell
dotnet build -c Release -o dist
.\dist\HWIDSnapshot.exe
```

En kolayı: `run.bat` (derler + açar).

Alternatif olarak standart çıktı (`bin\Release\net11.0-windows\HWIDSnapshot.exe`):

```powershell
dotnet run -c Release
```

### Kullanım akışı

1. Program açıkken **📸 Snapshot Al** → mevcut durum kaydedilir.
2. Test edeceğin sistemi/kurulumu çalıştır.
3. Tekrar **📸 Snapshot Al** → ikinci kayıt oluşur.
4. Sol listede **iki kaydı Ctrl ile seç** → **🔍 Karşılaştır**.
5. Bir fark satırını seçerek önceki ve sonraki değeri incele veya kopyala.

Üç veya daha fazla kaydı seçip **Karşılaştır** düğmesine basınca alan geçmişi açılır. Soldan sağa her konum seçili bir kaydı eskiden yeniye gösterir. Örneğin `1 → 2 → 1` ilk değere dönüşü, `1 → – → 1` ortadaki kayıtta alanın bulunmadığını gösterir. Numaralar her alan için ayrı atanır. Tüm kayıtlarda aynı kalan alanlar gizlenir. Bir çıktının tekrarı ya da sürekli değişmesi, tek başına seed kullanımını veya rastgeleliği kanıtlamaz.

Aynı bölüm ve anahtar birden çok kez geçiyorsa karşılaştırma her değerin tekrar sayısını korur. Yalnızca sıralamanın değişmesi fark üretmez. Eski bir toplayıcıda bulunmayan bir alan, ilk kez kaydedildiğinde eklenmiş görünür.

Kayıtlar şurada durur: `%LOCALAPPDATA%\HWIDSnapshot\snapshots\*.json`
(Butondaki **📂 Klasör** doğrudan açar.)

## Başsız / CLI / otomasyon modları

```powershell
# Tek envanter (JSON)
.\HWIDSnapshot.exe --capture C:\yol\ciktim.json

# İki snapshot karşılaştır (konsol)
.\HWIDSnapshot.exe --diff eski.json yeni.json

# CSV / HTML rapor
.\HWIDSnapshot.exe --csv  snapshot.json rapor.csv
.\HWIDSnapshot.exe --html snapshot.json rapor.html

# Diff'i CSV / HTML olarak
.\HWIDSnapshot.exe --diff-csv  eski.json yeni.json diff.csv
.\HWIDSnapshot.exe --diff-html eski.json yeni.json diff.html

# Otomatik izleme: her N saniyede snapshot + değişiklik tespiti
.\HWIDSnapshot.exe --watch 60          # sonsuz (Ctrl+C ile dur)
.\HWIDSnapshot.exe --watch 30 10       # her 30 sn, 10 kez

# PCR[0..23] (TBS/TPM gerekir)
.\HWIDSnapshot.exe --pcr

# NVMe identify ham döküm (geliştirme)
.\HWIDSnapshot.exe --nvmedump
```

`--watch` kayıtları `%LOCALAPPDATA%\HWIDSnapshot\watch\` altına yazar ve
değişiklikleri `changes.log`'a ekler.

## Kayıt karşılaştırması ve deneyler

**Karşılaştır** penceresindeki Önce ve Sonra seçicileri bağımsızdır. Önce kaydına ad verip sabitlediğinde seçim sonraki açılışta hatırlanır. Listeden özellikle iki kayıt seçersen bu seçim önceliklidir. Bölümü ve altındaki cihazı açarak alanları daraltabilir, tür filtresinden anlık ölçümleri veya tarama kapsamı farklarını inceleyebilirsin. Bir satır seçildiğinde değişen karakter aralığı ve iki tam değer alt panelde görünür.

Şema 2 kayıtları uygulama sürümü, yetki düzeyi, bölüm sonucu, satır sayısı ve geçen milisaniyeyi saklar. Süreler yalnızca kayıt detayında gösterilir. Eski kayıtların tarama koşulları bilinmez. “Veri döndü” bir bölümün en az bir değer ürettiğini belirtir. Eski toplayıcıların kendi içinde atladığı alanlar için hata nedeni bulunmayabilir.

Aygıt bağlantısı Windows PnP kayıtları ile o anda mevcut olan aygıtları karşılaştırır. Yazılım envanteri Windows kaldırma kayıtlarını (bilgisayar ve etkin kullanıcı) kapsar. Ekran düzeni aktif görüntü yollarını, sürücü paketleri ise PnP aygıt örneği bazında sürüm, tarih, sağlayıcı, sınıf ve INF bilgisini içerir. Eski sıra numaralı sürücü listesi ile yeni aygıt anahtarları arasındaki geçiş kapsam farkı olarak görünür. Fiziksel disk bölümünde benzersiz seri numarası eşleşiyorsa sıra değişimi tek başına fark üretmez.

Deney için **Deney koşulu** alanına örneğin “Kurulum A · seed 42”, **Tekrar** alanına deneme numarasını gir ve snapshot al. Aynı etiketi taşıyan kayıtlar **Deney sonuçları** sekmesinde birlikte değerlendirilir. İki koşul için her alanda farklı değer sayısı, alanın gözlendiği kayıt sayısı ve iki koşulda ortak görülen değer sayısı gösterilir. Karşılaştırma tekrar numarasından bağımsız olarak her kaydı bir gözlem sayar.

## GUI ek özellikler

- **📄 CSV** / **🌐 HTML** — seçili snapshot'ı dışa aktarır (HTML otomatik açılır).
- **⏱ İzle** — 60 sn'de bir otomatik snapshot alır, öncekiyle karşılaştırır, değişiklikte durum çubuğunda 🔔 gösterir.
- **🛡 Yönetici** — UAC ile yükseltir; TPM/PCR, Disk GUID, UEFI, BCD alanları dolar.

## Notlar

- **Yönetici olarak** çalıştırmak, TPM/PCR, disk GUID, UEFI/Secure Boot değişkenleri ve
  BCD boot entry gibi alanları doldurur. Arayüsteki **🛡 Yönetici** düğmesi UAC ile
  yeniden başlatır. Alan sayısı donanım ve erişim düzeyine bağlıdır.
- **PCR** için sistemde TBS üzerinden erişilebilir bir TPM 2.0 gerekir (`TbsDevice`).
  Erişilemezse araç zarifçe "PCR okunamadi" notu düşer.
- Uygulama envanter ve tercih dosyalarını yerel diske yazar.
- Kaynaktan derlemek için Windows ve .NET 11 SDK gerekir. Tek EXE üretmek için:
  ```powershell
  dotnet publish -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true
  ```
