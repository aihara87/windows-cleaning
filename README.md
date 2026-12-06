# WindowsCleaner

WindowsCleaner is a transparent, fail-closed disk cleaning utility for Windows 10 and Windows 11 built with **C# / .NET 8 (WPF)** and a **local ONNX classifier**. It combines deterministic safety guardrails, official Windows maintenance commands, NTFS hardlink accounting, and local gray-zone folder classification without sending any data off your machine.

## Screenshots

### System Summary & Multi-Drive Selection (Dark Mode)

![WindowsCleaner System Summary in Dark Mode](assets/screenshots/overview-dark.png)

### Drive Cleanup & Subfolder Breakdown (Dark Mode)

![WindowsCleaner Drive Cleanup in Dark Mode](assets/screenshots/cleaning-dark.png)

### Local ONNX AI Detection (Light Mode)

![WindowsCleaner AI Detection in Light Mode](assets/screenshots/ai-detection-light.png)

## Key Features

- **3-Zone Safety Architecture (Fail-Closed):**
  - **Safe Zone:** Temporary files older than `min_age_hours` (default 24 hours), browser caches (Edge, Chrome, Firefox, Brave, Opera), GPU/DirectX shader caches, and package manager caches.
  - **Approval Required:** Never checked automatically. Includes old Downloads installers, Recycle Bin, non-system drive cache folders, and uncertain gray-zone folders. Defaults to **Recycle Bin** so files can be restored.
  - **Protected (Hard Blocklist):** Permanently locked at Layer 1 across all drives (`System32`, `WinSxS`, `Program Files`, registry hives, credentials, `$RECYCLE.BIN`, `System Volume Information`, `WindowsApps`, and NTFS junctions/symlinks).
- **Multi-Drive Support (`C:`, `D:`, `E:`, ...):** Select which local fixed drives to scan on the Summary page. Non-system drives are scanned strictly for clean cache/temp folders (skipping junctions, `.git`, `node_modules`, executables, credentials, and project markers) and always land in **Approval Required** with **Recycle Bin** deletion.
- **Official Windows System Maintenance (`System & Drivers`):**
  - Superseded OEM driver cleanup via `pnputil /delete-driver` (without `/force`)
  - WinSxS Component Store analysis and cleanup via `DISM` (with explicit warning before optional `/ResetBase`)
  - Non-security Event Log cleanup (`>= 1 MB`) via `wevtutil cl` (`Security` channel is permanently excluded)
- **Local ONNX Classifier (`AI Detection`):** Evaluates gray-zone folders 100% locally (`assets/model/classifier.onnx`) with a strict `0.95` confidence floor, explainable top-3 trigger reasons, and persistent personal overrides in `user_overrides.json`.
- **Dry-Run Simulation & JSON Audit Logs:** Preview exact deletion actions before deleting anything, and inspect structured JSON audit reports in `Log History`.
- **Dual Theme & Live Multi-Language UI:** Switch instantly between **Dark Mode** / **Light Mode** (WCAG AA contrast verified) and **Bahasa Indonesia** / **English** from `Settings`.

## Download

Pre-built portable packages (`WindowsCleaner-vX.Y.Z-win-x64-portable.zip` + `SHA256SUMS.txt`) are published automatically on **GitHub Releases** via [release.yml](.github/workflows/release.yml).

1. Download the latest `win-x64-portable.zip` from the **Releases** page.
2. Verify the checksum against `SHA256SUMS.txt` (optional).
3. Extract the archive and run `WindowsCleaner.App.exe` (self-contained; no separate .NET 8 Runtime install required).

## Build & Test From Source

### Prerequisites

- Windows 10 or Windows 11 (64-bit)
- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)

### Commands (PowerShell)

Use `env.ps1` to keep NuGet packages and temporary build caches isolated inside `./.cache/` within the repository:

```powershell
# Load project-local cache paths
. .\env.ps1

# Build (Debug or Release)
dotnet build WindowsCleaner.sln -c Release

# Run full test suite
dotnet test WindowsCleaner.sln -c Release --no-build

# Publish portable self-contained win-x64 package
dotnet publish src\WindowsCleaner.App\WindowsCleaner.App.csproj `
  -c Release `
  -r win-x64 `
  --self-contained true `
  -p:DebugType=None `
  -p:DebugSymbols=false `
  -o publish\WindowsCleaner-win-x64
```

## Project Structure

```text
assets/
  model/             Pre-trained local ONNX classifier & feature schema
  screenshots/       Sanitized UI screenshots used in documentation
ml/                  Python dataset extraction, ONNX training, and safety gate checks
rules/               Hard blocklist and known cleaning rules (JSON)
src/
  WindowsCleaner.Core/   Scanning, safety guardrails, ONNX inference, and cleaners
  WindowsCleaner.App/    WPF .NET 8 desktop UI, themes, and localization (ID / EN)
tests/
  WindowsCleaner.Tests/  xUnit unit, safety guardrail, ML parity, and WPF STA UI tests
```

## Automated Releases

Every push to `main` (excluding docs-only changes) runs [release.yml](.github/workflows/release.yml) on `windows-latest`:

1. Restores, builds in `Release`, and runs all tests.
2. Automatically increments the SemVer tag (`v1.0.0`, then `patch` by default, `minor` for `feat:`, `major` for `feat!:` / `BREAKING CHANGE:`).
3. Publishes a self-contained `win-x64` portable `.zip` with version metadata and `SHA256SUMS.txt`, then publishes a GitHub Release with generated notes.

## License

This project is licensed under the [MIT License](LICENSE).
