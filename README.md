# HWID Snapshot

[Türkçe](README.tr.md) · [Download for Windows x64](https://github.com/yasinbalcik/HWIDSnapshot/releases/latest)

HWID Snapshot captures a read-only inventory of a Windows PC and compares it over time. Use it to inspect hardware replacements, driver updates, software installations and display configuration changes.

## Get started

1. Download **HWIDSnapshot.exe** from the latest release and run it on Windows x64. The executable includes the .NET runtime.
2. Choose **English** or **Türkçe** under **Dil / Language**. The app remembers your choice. The initial language follows the Windows UI language, with English as the fallback.
3. Select **Capture**, make the change you want to observe, and capture again. Open **Compare** to choose the before and after records. Pin a named baseline to reuse it later.

## Inventory and comparison

| Area | Examples |
| --- | --- |
| Hardware and firmware | SMBIOS, ACPI, CPU, GPU, RAM slots, monitor EDID, physical disks, partitions and NVMe health |
| Windows and devices | OS build, volumes, network interfaces, PnP presence, device driver versions, installed applications and active display paths |
| Platform security | Secure Boot state, TPM details and PCR readings where supported |
| Scan coverage | App version, schema, elevation, time spent per collector and whether it returned data |

Select a difference to inspect and copy the full values. The type filter separates hardware, configuration, measurements and coverage. Duplicate values retain their counts. A change in disk enumeration order can be matched by a unique serial number.

Select three or more records to view field history. For controlled experiments, enter a condition and an optional trial number when capturing. **Experiment results** compares the number of distinct, observed and shared values under two conditions. Repetition alone cannot establish how a value was generated.

Snapshots are stored under `%LOCALAPPDATA%\HWIDSnapshot\snapshots`. Snapshot files and exported reports may contain serial numbers, network and account identifiers, and OEM licensing information. Review their contents before sharing. Switching interface language preserves the recorded keys and values so older snapshots remain comparable.

## Command line

```powershell
.\HWIDSnapshot.exe --capture before.json
.\HWIDSnapshot.exe --diff before.json after.json
.\HWIDSnapshot.exe --csv before.json inventory.csv
.\HWIDSnapshot.exe --html before.json inventory.html
.\HWIDSnapshot.exe --diff-csv before.json after.json diff.csv
.\HWIDSnapshot.exe --diff-html before.json after.json diff.html
.\HWIDSnapshot.exe --watch 30 10
```

Watch mode writes snapshots and a change log under `%LOCALAPPDATA%\HWIDSnapshot\watch`. Available data depends on the device, drivers and Windows permissions. The desktop app offers **Run as administrator** for collectors that need elevation.

## Build from source

On Windows with the .NET 11 SDK, run these commands from the repository root.

```powershell
dotnet build -c Release
dotnet run -c Release
```

To produce the self-contained Windows x64 executable:

```powershell
dotnet publish -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=None -p:DebugSymbols=false
```

