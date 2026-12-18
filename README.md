# apk-secrets-hunter

Automated static secrets hunting and endpoint discovery pipeline for Android APKs — with built-in support for **Flutter** (`libapp.so` & `flutter_assets`) and **React Native** (`index.android.bundle` / Hermes).

It orchestrates standard mobile security and secret-scanning utilities into a single repeatable workflow, automatically merges sibling `split_config.*.apk` files with `base.apk`, enables **TruffleHog live verification by default**, filters common SDK noise, and generates structured Markdown reports.

> **Responsible Use:** Run this tool only against applications you own or have explicit written authorization to assess. Note that TruffleHog performs live credential verification by default (`Verified: true` / `Verified: false`).

## Features

- **Automatic Framework Detection:** Identifies Android Native, Flutter, React Native, or resource-only split APKs.
- **Split APK Handling:** Automatically merges sibling `split_config.*.apk` packages when scanning a directory containing `base.apk` so native libraries (`libapp.so`) are not missed or scanned out of context.
- **Native Artifact Extraction:** Extracts strings from Flutter `libapp.so`, React Native `index.android.bundle` (plaintext JS or binary/Hermes strings), and configuration files inside `flutter_assets/` (`.env`, `.json`, `.yaml`, `.yml`, `.properties`, `.txt`, `.cfg`, `.conf`).
- **Multi-Tool Pipeline:**
  1. `apkleaks` — URI, endpoint, and regex-based secret scanning.
  2. `jadx` — Java/Kotlin and resource decompilation.
  3. `trufflehog` — Detector and entropy scanning with **live verification enabled by default** to separate active credentials (`Verified: true`) from noise.
  4. `gitleaks` — Rule-based scanning across both decompiled source and extracted native artifacts.
  5. Custom `grep` — Extended pattern search across source code and configuration files with automatic noise filtering.
  6. Native string & URL extraction — Extracts unique URLs and matches from Flutter/React Native bundles.
- **Noise Reduction:** Filters common Android/JVM SDK false positives (`androidx`, `kotlin`, `kotlinx`, `org/apache`, `tika-mimetypes.xml`, `META-INF/io/sentry/`, XML schema URIs) while preserving full raw outputs.
- **Integrity-Checked Auto-Installer:** Optional installation of missing dependencies with mandatory SHA-256 checksum verification for GitHub release binaries (`trufflehog`, `gitleaks`).
- **Structured Markdown Reporting:** Produces a per-APK `SUMMARY_REPORT.md` and a unified `MASTER_REPORT.md` showing detected frameworks, finding counts, and verified TruffleHog hits.

## Requirements

- Linux (Debian/Ubuntu/Kali recommended) or WSL2 with Bash 4+
- Tools orchestrated by the pipeline:
  - `python3`
  - `apkleaks`
  - `jadx`
  - `trufflehog` (v3+)
  - `gitleaks`
  - `grep`, `unzip`, `strings` (`binutils`)

You can verify or install missing dependencies automatically:

```bash
chmod +x apksecrets.sh
./apksecrets.sh --install-only
```

Or run with `--no-install` if you prefer managing tools yourself and want to avoid invoking `sudo`.

## Installation

```bash
git clone https://github.com/ttlyxq/apk-secrets-hunter.git
cd apk-secrets-hunter
chmod +x apksecrets.sh
```

## Usage

```bash
./apksecrets.sh [options] <file.apk | app_name | directory> [...]
```

### Options

| Option | Description |
| --- | --- |
| `-o, --out <dir>` | Output directory for reports and extracted artifacts (default: `secrets_hunt_<timestamp>`). |
| `--no-install` | Do not auto-install missing tools (avoids running `sudo`). |
| `--install-only` | Verify/install required dependencies and exit. |
| `--no-filter` | Disable noise filtering for `apkleaks` and `grep` outputs. |
| `-h, --help` | Show help message and exit. |

### Examples

Scan a directory containing APK files or package subdirectories (`targets/<package-name>/base.apk` + splits):

```bash
./apksecrets.sh -o scan_results targets/
```

Scan specific APK files:

```bash
./apksecrets.sh -o scan_results com.example.app.apk com.example.partner.apk
```

Scan a single `base.apk` without auto-installing missing tools (sibling `split_config.*.apk` files in the same directory are merged automatically):

```bash
./apksecrets.sh -o scan_results --no-install targets/com.example.app/base.apk
```

Keep unfiltered `grep` and `apkleaks` results for manual review:

```bash
./apksecrets.sh -o scan_results --no-filter targets/
```

## Output Structure

```text
scan_results/
├── MASTER_REPORT.md
└── <app_name>/
    ├── SUMMARY_REPORT.md
    ├── apkleaks_results.txt
    ├── apkleaks_filtered.txt
    ├── apkleaks_log.txt
    ├── jadx_output/
    ├── jadx_log.txt
    ├── native_extracted/
    │   ├── *.strings.txt / *.js
    │   └── assets/
    ├── native_findings.txt
    ├── native_findings_raw.txt
    ├── native_urls.txt
    ├── trufflehog_results.json
    ├── trufflehog_log.txt
    ├── gitleaks_results.json
    ├── gitleaks_native_results.json
    ├── gitleaks_log.txt
    ├── grep_results.txt
    └── grep_results_raw.txt
```

## Triaging Results

Automated scanners produce false positives alongside real findings. When reviewing reports:

- **Prioritize `Verified: true` in `trufflehog_results.json`:** Unverified hits should be reviewed manually before drawing conclusions.
- **Distinguish client identifiers from secrets:** Keys embedded in Android apps (such as Google Maps/Firebase `AIza...` keys or public DSN/client tokens) are often designed to be client-facing. They become a security issue only when server-side restrictions or security rules are misconfigured.
- **Expect library constants in `gitleaks_results.json`:** Standard libraries (e.g., `androidx/`, `kotlin/`, `kotlinx/`, `org/apache/tika/mime/tika-mimetypes.xml`, SDK verification files) frequently trigger generic regex rules.
- **Review `native_urls.txt`:** Staging/test endpoints, internal hosts, or unexpected API domains inside `libapp.so` / `index.android.bundle` often provide valuable architectural insight beyond hardcoded secrets.
- **Never commit scan artifacts:** Keep APKs, decompiled code, and JSON/text reports out of version control.

## License

Released under the [MIT License](LICENSE).
