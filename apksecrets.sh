#!/usr/bin/env bash
#
# apksecrets.sh
# Automated static secrets hunting and endpoint discovery tool for Android APKs,
# including Flutter (libapp.so / flutter_assets) and React Native (index.android.bundle).
#
# Pipeline:
#   [0/6] Architecture detection & native asset extraction (merges sibling split APKs)
#   [1/6] apkleaks (URIs, endpoints, secrets)
#   [2/6] jadx (DEX/resource decompilation)
#   [3/6] trufflehog (detector & entropy scan with live verification enabled by default)
#   [4/6] gitleaks (rule-based scan)
#   [5/6] Custom filtered grep (decompiled source & config assets)
#   [6/6] Native string & URL extraction (Flutter / React Native)
#
# Usage:
#   ./apksecrets.sh [options] <file.apk | app_name | directory> [...]
#
# Options:
#   -o, --out <dir>     Output directory for reports and artifacts
#   --no-install        Disable automatic installation of missing tools (no sudo)
#   --install-only      Verify/install required tools and exit
#   --no-filter         Disable noise filtering for apkleaks and grep outputs
#   -h, --help          Show this help message
#
set -uo pipefail

# 1. Configure PATH safely under set -u
for extra_path in "${HOME:+$HOME/.local/bin}" "/usr/local/bin"; do
    [[ -z "$extra_path" ]] && continue
    if [[ ":${PATH:-}:" != *":$extra_path:"* ]]; then
        export PATH="${PATH:+$PATH:}$extra_path"
    fi
done

# 2. Global state & temporary directory cleanup
declare -A FAILED_TOOLS=()
declare -A SEEN_APKS=()
declare -a TMP_DIRS=()
APT_UPDATED=0
NO_INSTALL=0
INSTALL_ONLY=0
USE_FILTER=1
BASE_OUTDIR="secrets_hunt_$(date +%Y%m%d_%H%M%S)"
INPUTS=()

cleanup() {
    local d
    for d in "${TMP_DIRS[@]+"${TMP_DIRS[@]}"}"; do
        [[ -n "$d" && -d "$d" ]] && rm -rf "$d"
    done
}
trap cleanup EXIT INT TERM

usage() {
    cat <<EOF
Usage:
  $0 [options] <file.apk | app_name | directory> [...]

Options:
  -o, --out <dir>   Directory to store reports and extracted artifacts
                    (default: secrets_hunt_<timestamp>)
  --no-install      Do not auto-install missing tools (avoids invoking sudo)
  --install-only    Check/install required dependencies and exit
  --no-filter       Disable noise filtering for apkleaks and grep outputs
  -h, --help        Show this help message

Examples:
  $0 -o scan_results targets/
  $0 -o scan_results com.example.app.apk com.example.admin.apk
  $0 -o scan_results --no-install targets/com.example.app/base.apk
  $0 --install-only
EOF
}

abs_path() {
    if command -v realpath &>/dev/null; then
        realpath -m "$1"
    elif command -v python3 &>/dev/null; then
        python3 -c 'import os, sys; print(os.path.abspath(sys.argv[1]))' "$1"
    else
        case "$1" in
            /*) printf '%s\n' "$1" ;;
            *)  printf '%s/%s\n' "$PWD" "$1" ;;
        esac
    fi
}

url_encode() {
    local val="$1"
    if command -v python3 &>/dev/null; then
        python3 -c 'import urllib.parse, sys; print(urllib.parse.quote(sys.argv[1], safe="/._-"))' "$val"
    else
        printf '%s' "$val" | sed 's/ /%20/g'
    fi
}

# 3. Argument parsing
while [[ $# -gt 0 ]]; do
    case "$1" in
        -o|--out)
            if [[ $# -lt 2 ]]; then
                echo "[!] Option $1 requires a directory name." >&2
                exit 1
            fi
            BASE_OUTDIR="$2"
            shift 2
            ;;
        --no-install)
            NO_INSTALL=1
            shift
            ;;
        --install-only)
            INSTALL_ONLY=1
            shift
            ;;
        --no-filter)
            USE_FILTER=0
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            INPUTS+=("$@")
            break
            ;;
        -*)
            echo "[!] Unknown option: $1" >&2
            usage
            exit 1
            ;;
        *)
            INPUTS+=("$1")
            shift
            ;;
    esac
done

# 4. Dependency management (SHA-256 verified GitHub releases)
apt_update_once() {
    if [[ "$APT_UPDATED" -eq 0 ]]; then
        echo "[*] Updating apt package index (once)..."
        sudo apt update
        APT_UPDATED=1
    fi
}

ensure_helper() {
    local pkg="$1"
    local cmd="${2:-$1}"
    if ! command -v "$cmd" &>/dev/null; then
        if [[ "$NO_INSTALL" -eq 1 ]]; then
            echo "[!] Required helper '$cmd' is missing (--no-install enabled)." >&2
            return 1
        fi
        apt_update_once
        sudo apt install -y "$pkg"
        hash -r
    fi
    command -v "$cmd" &>/dev/null
}

install_grep()     { apt_update_once; sudo apt install -y grep; }
install_jadx()     { apt_update_once; sudo apt install -y jadx; }
install_binutils() { apt_update_once; sudo apt install -y binutils; }
install_unzip()    { apt_update_once; sudo apt install -y unzip; }
install_python3()  { apt_update_once; sudo apt install -y python3; }

install_apkleaks() {
    if command -v pipx &>/dev/null; then
        pipx install apkleaks
    elif command -v pip3 &>/dev/null; then
        pip3 install --user --break-system-packages apkleaks 2>/dev/null \
            || pip3 install --user apkleaks
    else
        apt_update_once
        sudo apt install -y python3-pip
        pip3 install --user --break-system-packages apkleaks
    fi
}

# Download and install latest GitHub release archive with mandatory SHA-256 check
install_github_release_bin() {
    local repo="$1"
    local bin_name="$2"
    local arch_pattern="$3"

    ensure_helper curl || return 1
    ensure_helper tar || return 1
    ensure_helper python3 || return 1

    local tmp_dir
    tmp_dir="$(mktemp -d)"
    TMP_DIRS+=("$tmp_dir")

    local api_json="$tmp_dir/release.json"
    if ! curl -fSL --connect-timeout 15 --max-time 60 --retry 2 \
        -H "Accept: application/vnd.github+json" \
        "https://api.github.com/repos/${repo}/releases/latest" \
        -o "$api_json"; then
        echo "[!] Failed to fetch latest release metadata for $bin_name (check network or API rate limit)." >&2
        return 1
    fi

    local parsed
    parsed="$(python3 - "$api_json" "$bin_name" "$arch_pattern" <<'EOF' || true
import json, re, sys

api_path, bin_name, arch_pat = sys.argv[1], sys.argv[2], sys.argv[3]
with open(api_path, encoding="utf-8", errors="ignore") as f:
    data = json.load(f)

if not isinstance(data, dict) or "assets" not in data:
    sys.exit(1)

asset_re = re.compile(rf"^{re.escape(bin_name)}_[0-9][^/]*_{re.escape(arch_pat)}\.tar\.gz$", re.IGNORECASE)
tar_url = ""
tar_name = ""
checksum_url = ""

for asset in data.get("assets", []):
    name = asset.get("name", "")
    url = asset.get("browser_download_url", "")
    if asset_re.match(name) and not tar_url:
        tar_url = url
        tar_name = name
    elif "checksums.txt" in name.lower() and not name.lower().endswith((".sig", ".pem")) and not checksum_url:
        checksum_url = url

if not tar_url:
    sys.exit(2)

print(f"{tar_name}\t{tar_url}\t{checksum_url}")
EOF
)"
    if [[ -z "$parsed" ]]; then
        echo "[!] Could not find matching release asset for $bin_name ($arch_pattern)." >&2
        return 1
    fi

    local tar_name tar_url checksum_url
    IFS=$'\t' read -r tar_name tar_url checksum_url <<< "$parsed"

    echo "[*] Downloading $tar_name..."
    if ! curl -fL --progress-bar --connect-timeout 15 --max-time 300 --retry 2 \
        "$tar_url" -o "$tmp_dir/$tar_name"; then
        echo "[!] Download failed for $tar_name." >&2
        return 1
    fi

    if [[ -n "$checksum_url" ]] && command -v sha256sum &>/dev/null; then
        echo "[*] Verifying SHA-256 checksum for $tar_name..."
        if curl -fSL --connect-timeout 15 --max-time 60 --retry 2 \
            "$checksum_url" -o "$tmp_dir/checksums.txt"; then
            local expected_hash actual_hash
            expected_hash="$(python3 - "$tmp_dir/checksums.txt" "$tar_name" <<'EOF' || true
import sys
chk_path, target = sys.argv[1], sys.argv[2]
with open(chk_path, encoding="utf-8", errors="ignore") as f:
    for line in f:
        parts = line.strip().split()
        if len(parts) >= 2:
            fname = parts[-1].lstrip("*")
            if fname == target:
                print(parts[0].lower())
                break
EOF
)"
            if [[ -n "$expected_hash" ]]; then
                actual_hash="$(sha256sum "$tmp_dir/$tar_name" | awk '{print tolower($1)}')"
                if [[ "$actual_hash" != "$expected_hash" ]]; then
                    echo "[!] SHA-256 mismatch for $tar_name! Aborting installation." >&2
                    return 1
                fi
                echo "[+] SHA-256 checksum verified."
            else
                echo "[!] Checksum entry not found for $tar_name — aborting installation." >&2
                return 1
            fi
        else
            echo "[!] Failed to download checksums.txt — aborting installation." >&2
            return 1
        fi
    else
        echo "[!] checksums.txt or sha256sum unavailable — aborting automatic installation." >&2
        return 1
    fi

    if ! tar -xzf "$tmp_dir/$tar_name" -C "$tmp_dir"; then
        echo "[!] Failed to extract $tar_name." >&2
        return 1
    fi

    local bin_path
    bin_path="$(find "$tmp_dir" -type f -name "$bin_name" | head -n 1)"
    if [[ -z "$bin_path" ]]; then
        echo "[!] Executable '$bin_name' not found inside archive." >&2
        return 1
    fi

    sudo install -m 755 "$bin_path" "/usr/local/bin/$bin_name"
}

install_trufflehog() {
    local arch=""
    case "$(uname -m)" in
        x86_64|amd64)   arch="linux_amd64" ;;
        aarch64|arm64)  arch="linux_arm64" ;;
        *)
            echo "[!] Unsupported architecture for trufflehog auto-install: $(uname -m)" >&2
            return 1
            ;;
    esac
    install_github_release_bin "trufflesecurity/trufflehog" "trufflehog" "$arch"
}

install_gitleaks() {
    apt_update_once
    if sudo apt install -y gitleaks; then
        hash -r
        command -v gitleaks &>/dev/null && return 0
    fi

    echo "[*] gitleaks unavailable via apt; installing latest GitHub release..."
    local arch=""
    case "$(uname -m)" in
        x86_64|amd64)   arch="linux_x64" ;;
        aarch64|arm64)  arch="linux_arm64" ;;
        *)
            echo "[!] Unsupported architecture for gitleaks auto-install: $(uname -m)" >&2
            return 1
            ;;
    esac
    install_github_release_bin "gitleaks/gitleaks" "gitleaks" "$arch"
}

ensure_tool() {
    local tool="$1"
    if command -v "$tool" &>/dev/null; then
        return 0
    fi

    if [[ "$NO_INSTALL" -eq 1 ]] || [[ -n "${FAILED_TOOLS[$tool]:-}" ]]; then
        return 1
    fi

    echo "[*] '$tool' not found, installing automatically..."
    case "$tool" in
        jadx)       install_jadx ;;
        apkleaks)   install_apkleaks ;;
        trufflehog) install_trufflehog ;;
        gitleaks)   install_gitleaks ;;
        grep)       install_grep ;;
        strings)    install_binutils ;;
        unzip)      install_unzip ;;
        python3)    install_python3 ;;
        *)          return 1 ;;
    esac

    hash -r
    if ! command -v "$tool" &>/dev/null; then
        FAILED_TOOLS["$tool"]=1
        echo "[!] Failed to install '$tool' — dependent steps will be skipped." >&2
        return 1
    fi

    echo "[+] Installed '$tool' successfully."
    return 0
}

check_and_install_tools() {
    echo "===== [0] Checking Required Tools ====="
    local tool
    for tool in python3 apkleaks jadx trufflehog gitleaks grep unzip strings; do
        if command -v "$tool" &>/dev/null; then
            echo "[+] $tool installed"
        elif [[ "$NO_INSTALL" -eq 1 ]]; then
            echo "[-] $tool missing (skipped due to --no-install)"
        else
            ensure_tool "$tool" || true
        fi
    done
    echo ""
}

if [[ "$INSTALL_ONLY" -eq 1 ]]; then
    check_and_install_tools
    exit 0
fi

if [[ ${#INPUTS[@]} -eq 0 ]]; then
    usage
    exit 1
fi

# 5. Build deduplicated APK list (supports directories with base.apk + sibling split APKs)
add_apk_unique() {
    local candidate
    candidate="$(abs_path "$1")"
    if [[ -z "${SEEN_APKS[$candidate]:-}" ]]; then
        SEEN_APKS["$candidate"]=1
        APK_LIST+=("$candidate")
    fi
}

APK_LIST=()
for item in "${INPUTS[@]}"; do
    if [[ -d "$item" ]]; then
        shopt -s nullglob
        dir_apks=("$item"/*.apk)
        sub_bases=("$item"/*/base.apk)
        shopt -u nullglob
        if [[ ${#dir_apks[@]} -gt 0 ]]; then
            has_base=0
            for f in "${dir_apks[@]}"; do
                [[ "$(basename "$f")" == "base.apk" ]] && has_base=1
            done
            for f in "${dir_apks[@]}"; do
                bn="$(basename "$f")"
                if [[ "$has_base" -eq 1 && "$bn" == split_config.*.apk ]]; then
                    echo "[*] Merging $bn with base.apk (will not scan separately)."
                    continue
                fi
                add_apk_unique "$f"
            done
        elif [[ ${#sub_bases[@]} -gt 0 ]]; then
            for f in "${sub_bases[@]}"; do
                add_apk_unique "$f"
            done
        else
            echo "[!] No APK files found in directory or immediate subdirectories: $item"
        fi
    elif [[ -f "$item" ]]; then
        add_apk_unique "$item"
    elif [[ -f "${item}.apk" ]]; then
        add_apk_unique "${item}.apk"
    else
        echo "[!] File or directory not found (skipped): $item"
    fi
done

if [[ ${#APK_LIST[@]} -eq 0 ]]; then
    echo "[!] No valid APK files found to scan." >&2
    exit 1
fi

BASE_OUTDIR="$(abs_path "$BASE_OUTDIR")"
mkdir -p "$BASE_OUTDIR"
MASTER_REPORT="$BASE_OUTDIR/MASTER_REPORT.md"

# 6. Parsing, counting, and noise filtering helpers
# Outputs: "<count>|<format>" where format is json, text, or empty
parse_apkleaks_output() {
    local raw_file="$1"
    local filtered_file="$2"
    local use_filter="$3"

    [[ ! -s "$raw_file" ]] && { : > "$filtered_file"; echo "0|empty"; return; }

    if ! command -v python3 &>/dev/null; then
        cp "$raw_file" "$filtered_file"
        local c
        c="$(grep -cve '^[[:space:]]*$' "$filtered_file" 2>/dev/null || true)"
        [[ "$c" =~ ^[0-9]+$ ]] || c=0
        echo "${c}|text"
        return
    fi

    python3 - "$raw_file" "$filtered_file" "$use_filter" <<'EOF'
import json, re, sys

raw_path, filt_path, use_filter = sys.argv[1], sys.argv[2], sys.argv[3] == "1"

NOISE_PATTERNS = [
    r"schemas\.android\.com/",
    r"www\.w3\.org/",
    r"ns\.adobe\.com/",
    r"xmlpull\.org/",
    r"www\.apache\.org/licenses",
    r"schemas\.xmlsoap\.org/",
]
noise_re = re.compile("|".join(NOISE_PATTERNS), re.IGNORECASE)

def is_noise(text: str) -> bool:
    return use_filter and bool(noise_re.search(text))

with open(raw_path, encoding="utf-8", errors="ignore") as f:
    raw = f.read().strip()

if not raw or raw in ("[]", "{}"):
    open(filt_path, "w", encoding="utf-8").close()
    print("0|empty")
    sys.exit(0)

try:
    data = json.loads(raw)
    items = []
    if isinstance(data, dict) and "results" in data:
        res = data["results"]
        if isinstance(res, dict):
            for section, vals in res.items():
                if isinstance(vals, list):
                    for v in vals:
                        s = str(v).strip()
                        if s and not is_noise(s):
                            items.append(f"[{section}] {s}")
                elif vals is not None:
                    s = str(vals).strip()
                    if s and not is_noise(s):
                        items.append(f"[{section}] {s}")
        elif isinstance(res, list):
            for v in res:
                s = str(v).strip()
                if s and not is_noise(s):
                    items.append(s)
    elif isinstance(data, list):
        for v in data:
            s = str(v).strip()
            if s and not is_noise(s):
                items.append(s)
    elif isinstance(data, dict):
        for k, v in data.items():
            s = f"{k}: {v}"
            if not is_noise(s):
                items.append(s)
    with open(filt_path, "w", encoding="utf-8") as out:
        out.write("\n".join(items) + ("\n" if items else ""))
    print(f"{len(items)}|json")
    sys.exit(0)
except Exception:
    pass

# Plain text format produced by apkleaks: [Section] followed by "- value" lines
section = "General"
items = []
for line in raw.splitlines():
    s = line.strip()
    if not s:
        continue
    if s.startswith("[") and s.endswith("]"):
        section = s[1:-1]
        continue
    if s.startswith("- "):
        val = s[2:].strip()
        if val and not is_noise(val):
            items.append(f"[{section}] {val}")
    elif not s.startswith(("INFO ", "** ", "Scanning ", "Results ")):
        if not is_noise(s):
            items.append(f"[{section}] {s}")

with open(filt_path, "w", encoding="utf-8") as out:
    out.write("\n".join(items) + ("\n" if items else ""))
print(f"{len(items)}|text")
EOF
}

# Outputs: "<total>|<verified>" for TruffleHog NDJSON
count_trufflehog_findings() {
    local file="$1"
    [[ ! -s "$file" ]] && { echo "0|0"; return; }

    if ! command -v python3 &>/dev/null; then
        local c
        c="$(grep -cve '^[[:space:]]*$' "$file" 2>/dev/null || true)"
        [[ "$c" =~ ^[0-9]+$ ]] || c=0
        echo "${c}|0"
        return
    fi

    python3 - "$file" <<'EOF'
import json, sys

total = 0
verified = 0
with open(sys.argv[1], encoding="utf-8", errors="ignore") as f:
    for line in f:
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except Exception:
            continue
        if isinstance(obj, dict) and obj:
            total += 1
            if obj.get("Verified") is True:
                verified += 1
print(f"{total}|{verified}")
EOF
}

count_json_array_findings() {
    local file="$1"
    [[ ! -s "$file" ]] && { echo 0; return; }

    if ! command -v python3 &>/dev/null; then
        local c
        c="$(grep -cve '^[[:space:]]*$' "$file" 2>/dev/null || true)"
        [[ "$c" =~ ^[0-9]+$ ]] || c=0
        echo "$c"
        return
    fi

    python3 - "$file" <<'EOF'
import json, sys

with open(sys.argv[1], encoding="utf-8", errors="ignore") as f:
    raw = f.read().strip()

if not raw or raw in ("[]", "{}"):
    print(0)
    sys.exit(0)

try:
    data = json.loads(raw)
    print(len(data) if isinstance(data, (list, dict)) else 0)
except Exception:
    print(0)
EOF
}

filter_grep_noise() {
    local raw_file="$1"
    local filtered_file="$2"

    [[ ! -s "$raw_file" ]] && { : > "$filtered_file"; echo 0; return; }

    local c=0
    if [[ "$USE_FILTER" -eq 0 ]]; then
        cp "$raw_file" "$filtered_file"
    else
        grep -viE \
            '/(androidx|android/support|kotlin|kotlinx|org/jetbrains|org/apache|com/google/android/material|okhttp3|retrofit2)/|/R(\$[^/]+)?\.java:|tika-mimetypes\.xml|META-INF/io/sentry/|schemas\.android\.com/|www\.w3\.org/|ns\.adobe\.com/|xmlpull\.org/|apache\.org/licenses' \
            "$raw_file" > "$filtered_file" 2>/dev/null || true
    fi

    c="$(grep -cve '^[[:space:]]*$' "$filtered_file" 2>/dev/null || true)"
    [[ "$c" =~ ^[0-9]+$ ]] || c=0
    echo "$c"
}

# Detect app framework, inspect sibling split APKs, and extract Flutter/RN artifacts
inspect_app_tech_and_native() {
    local apk="$1"
    local outdir="$2"
    local native_dir="$outdir/native_extracted"
    local tech="Android Native"
    local is_split_empty=0

    if ! command -v unzip &>/dev/null; then
        echo "Unknown (unzip missing)|0|0"
        return
    fi

    local apk_dir
    apk_dir="$(dirname "$apk")"
    local related_apks=("$apk")

    if [[ "$(basename "$apk")" == "base.apk" ]]; then
        shopt -s nullglob
        local sp
        for sp in "$apk_dir"/split_config.*.apk; do
            related_apks+=("$sp")
        done
        shopt -u nullglob
    fi

    local listing=""
    local has_dex=0 has_flutter=0 has_rn=0
    local r
    for r in "${related_apks[@]}"; do
        listing="$(unzip -l "$r" 2>/dev/null || true)"
        grep -qE '\.dex$' <<< "$listing" && has_dex=1
        grep -qE 'libapp\.so$|libflutter\.so$|flutter_assets/' <<< "$listing" && has_flutter=1
        grep -qE 'index\.android\.bundle$|libhermes\.so$|libreactnative' <<< "$listing" && has_rn=1
    done

    if [[ "$has_flutter" -eq 1 && "$has_rn" -eq 1 ]]; then
        tech="Flutter + React Native"
    elif [[ "$has_flutter" -eq 1 ]]; then
        tech="Flutter"
    elif [[ "$has_rn" -eq 1 ]]; then
        tech="React Native"
    elif [[ "$has_dex" -eq 0 ]]; then
        tech="Split/No-Code"
        is_split_empty=1
    fi

    local extracted_count=0
    local tmp_native
    tmp_native="$(mktemp -d)"
    TMP_DIRS+=("$tmp_native")

    for r in "${related_apks[@]}"; do
        local entries
        entries="$(unzip -Z1 "$r" 2>/dev/null || true)"

        # Extract Flutter (libapp.so) and React Native (index.android.bundle)
        local target_entry
        while IFS= read -r target_entry; do
            [[ -z "$target_entry" ]] && continue
            local safe_tag
            safe_tag="$(basename "$r" .apk)_$(basename "$target_entry")"
            mkdir -p "$native_dir"
            if unzip -p "$r" "$target_entry" > "$tmp_native/$safe_tag" 2>/dev/null; then
                if [[ "$target_entry" == *index.android.bundle ]]; then
                    if command -v file &>/dev/null && file "$tmp_native/$safe_tag" 2>/dev/null | grep -qi text; then
                        cp "$tmp_native/$safe_tag" "$native_dir/${safe_tag}.js"
                        extracted_count=$((extracted_count + 1))
                    elif command -v strings &>/dev/null; then
                        strings -n 6 "$tmp_native/$safe_tag" > "$native_dir/${safe_tag}.strings.txt"
                        extracted_count=$((extracted_count + 1))
                    fi
                elif command -v strings &>/dev/null; then
                    strings -n 8 "$tmp_native/$safe_tag" > "$native_dir/${safe_tag}.strings.txt"
                    extracted_count=$((extracted_count + 1))
                fi
            fi
        done < <(grep -E '(^|/)libapp\.so$|(^|/)index\.android\.bundle$' <<< "$entries" || true)

        # Extract useful configuration files under flutter_assets
        while IFS= read -r target_entry; do
            [[ -z "$target_entry" ]] && continue
            mkdir -p "$native_dir/assets"
            local out_asset="$native_dir/assets/$(echo "$target_entry" | tr '/' '_')"
            if unzip -p "$r" "$target_entry" > "$out_asset" 2>/dev/null; then
                extracted_count=$((extracted_count + 1))
            fi
        done < <(grep -E 'flutter_assets/.*(\.(env|json|yaml|yml|properties|txt|cfg|conf)|/\.env[^/]*)$' <<< "$entries" | grep -viE '(AssetManifest|FontManifest|NOTICES|kernel_blob)' || true)
    done

    echo "${tech}|${is_split_empty}|${extracted_count}"
}

# 7. Main per-APK scan routine
scan_apk() {
    local apk="$1"
    local idx="$2"
    local total="$3"
    local base_name
    base_name="$(basename "$apk" .apk)"
    local app_name="$base_name"

    # Use parent directory name when scanning a package folder containing base.apk
    if [[ "$base_name" == "base" ]]; then
        local parent_name
        parent_name="$(basename "$(dirname "$apk")")"
        if [[ -n "$parent_name" && "$parent_name" != "." && "$parent_name" != "/" ]]; then
            app_name="$parent_name"
        fi
    fi

    local dir_name="$app_name"
    local suffix=2
    while [[ -e "$BASE_OUTDIR/$dir_name" ]]; do
        dir_name="${app_name}_${suffix}"
        suffix=$((suffix + 1))
    done

    local outdir="$BASE_OUTDIR/$dir_name"
    local jadx_dir="$outdir/jadx_output"
    local native_dir="$outdir/native_extracted"
    local report="$outdir/SUMMARY_REPORT.md"
    mkdir -p "$outdir"

    local apkl_status="skipped"
    local th_status="skipped"
    local gl_status="skipped"
    local grep_status="skipped"
    local native_status="0"

    echo ""
    echo "=========================================================="
    echo "[*] ($idx/$total) Scanning: $app_name"
    echo "[*] File: $apk"
    echo "[*] Output: $outdir"
    echo "=========================================================="

    {
        echo "# Secrets Hunting Report - $app_name"
        echo "Date: $(date)"
        echo "File: \`$apk\`"
        echo ""
    } > "$report"

    # ---------- 0) Architecture detection & native extraction ----------
    echo ""
    echo "===== [0/6] Framework Detection & Native Extraction ====="
    local tech_info tech is_split_empty native_files
    tech_info="$(inspect_app_tech_and_native "$apk" "$outdir")"
    IFS='|' read -r tech is_split_empty native_files <<< "$tech_info"
    echo "[*] Framework: $tech | Extracted native/asset files: $native_files"
    {
        echo "## Application Info"
        echo "* Detected framework: **$tech**"
        echo "* Extracted Flutter/RN files: $native_files"
        if [[ "$is_split_empty" -eq 1 ]]; then
            echo "* Warning: No \`classes.dex\` or native libraries found. This may be a resource-only split APK."
        fi
        echo ""
    } >> "$report"

    if [[ "$is_split_empty" -eq 1 ]]; then
        echo "[!] Warning: No bytecode found in this APK (resource-only split APK?)."
    fi

    # ---------- 1) apkleaks ----------
    echo ""
    echo "===== [1/6] apkleaks ====="
    if ensure_tool apkleaks; then
        local apkl_raw="$outdir/apkleaks_results.txt"
        local apkl_filt="$outdir/apkleaks_filtered.txt"
        apkleaks -f "$apk" -o "$apkl_raw" 2>&1 | tee "$outdir/apkleaks_log.txt"
        local apkl_rc="${PIPESTATUS[0]}"

        if (( apkl_rc != 0 )); then
            echo "[!] apkleaks exited with status $apkl_rc"
        fi

        local parsed_apkl apkl_count apkl_fmt
        parsed_apkl="$(parse_apkleaks_output "$apkl_raw" "$apkl_filt" "$USE_FILTER")"
        IFS='|' read -r apkl_count apkl_fmt <<< "$parsed_apkl"
        [[ "$apkl_count" =~ ^[0-9]+$ ]] || apkl_count=0

        echo "## apkleaks" >> "$report"
        if (( apkl_rc != 0 )) && (( apkl_count == 0 )); then
            echo "Error: \`apkleaks\` failed (exit code: $apkl_rc). See \`apkleaks_log.txt\`." >> "$report"
            apkl_status="failed"
        elif (( apkl_count > 0 )); then
            echo "Findings: **$apkl_count** (raw output format: \`$apkl_fmt\`, raw file: \`apkleaks_results.txt\`)" >> "$report"
            echo '```text' >> "$report"
            cat "$apkl_filt" >> "$report"
            echo '```' >> "$report"
            apkl_status="$apkl_count"
        else
            echo "No relevant findings after filtering (raw output in \`apkleaks_results.txt\`)." >> "$report"
            apkl_status="0"
        fi
        echo "" >> "$report"
    else
        {
            echo "## apkleaks"
            echo "Skipped (tool not installed)."
            echo ""
        } >> "$report"
    fi

    # ---------- 2) jadx ----------
    echo ""
    echo "===== [2/6] jadx (Decompilation) ====="
    local jadx_ready=0
    if ensure_tool jadx; then
        jadx -d "$jadx_dir" "$apk" 2>&1 | tee "$outdir/jadx_log.txt"
        local jadx_rc="${PIPESTATUS[0]}"
        echo "## jadx" >> "$report"
        if [[ -d "$jadx_dir" ]] && [[ -n "$(ls -A "$jadx_dir" 2>/dev/null)" ]]; then
            jadx_ready=1
            if (( jadx_rc != 0 )); then
                echo "Decompiled with errors (exit code: $jadx_rc) to: \`$jadx_dir\` — see \`jadx_log.txt\`." >> "$report"
            else
                echo "Decompiled successfully to: \`$jadx_dir\`" >> "$report"
            fi
        else
            echo "Error: Decompilation failed (exit code: $jadx_rc) or produced no output. See \`jadx_log.txt\`." >> "$report"
        fi
        echo "" >> "$report"
    else
        {
            echo "## jadx"
            echo "Skipped (tool not installed)."
            echo ""
        } >> "$report"
    fi

    local scan_targets=()
    [[ "$jadx_ready" -eq 1 ]] && scan_targets+=("$jadx_dir")
    [[ -d "$native_dir" && -n "$(ls -A "$native_dir" 2>/dev/null)" ]] && scan_targets+=("$native_dir")

    # ---------- 3) trufflehog (live verification enabled by default) ----------
    echo ""
    echo "===== [3/6] trufflehog ====="
    if [[ ${#scan_targets[@]} -gt 0 ]]; then
        if ensure_tool trufflehog; then
            local th_out="$outdir/trufflehog_results.json"
            : > "$th_out"
            : > "$outdir/trufflehog_log.txt"
            local th_rc=0 target
            for target in "${scan_targets[@]}"; do
                trufflehog filesystem "$target" --json >> "$th_out" 2>>"$outdir/trufflehog_log.txt" || th_rc=$?
            done

            local th_counts th_total th_verified
            th_counts="$(count_trufflehog_findings "$th_out")"
            IFS='|' read -r th_total th_verified <<< "$th_counts"
            [[ "$th_total" =~ ^[0-9]+$ ]] || th_total=0
            [[ "$th_verified" =~ ^[0-9]+$ ]] || th_verified=0

            echo "## trufflehog" >> "$report"
            if (( th_rc != 0 )) && (( th_total == 0 )); then
                echo "Error: \`trufflehog\` failed (exit code: $th_rc). See \`trufflehog_log.txt\`." >> "$report"
                th_status="failed"
            else
                echo "Findings: **$th_total** (Verified: **$th_verified**)" >> "$report"
                echo "Details: \`trufflehog_results.json\`" >> "$report"
                if (( th_verified > 0 )); then
                    th_status="$th_total ($th_verified verified)"
                else
                    th_status="$th_total"
                fi
            fi
            echo "" >> "$report"
        else
            {
                echo "## trufflehog"
                echo "Skipped (tool not installed)."
                echo ""
            } >> "$report"
        fi
    else
        echo "[!] Skipping trufflehog (no decompiled or extracted directories available)."
        {
            echo "## trufflehog"
            echo "Skipped (no extracted files to scan)."
            echo ""
        } >> "$report"
    fi

    # ---------- 4) gitleaks ----------
    echo ""
    echo "===== [4/6] gitleaks ====="
    if [[ ${#scan_targets[@]} -gt 0 ]]; then
        if ensure_tool gitleaks; then
            : > "$outdir/gitleaks_log.txt"
            local gl_total=0 gl_err=0 target_idx=0
            for target in "${scan_targets[@]}"; do
                target_idx=$((target_idx + 1))
                local gl_file="$outdir/gitleaks_results.json"
                [[ "$target_idx" -gt 1 ]] && gl_file="$outdir/gitleaks_native_results.json"

                gitleaks detect --no-git --source "$target" -r "$gl_file" 2>&1 | tee -a "$outdir/gitleaks_log.txt"
                local gl_rc="${PIPESTATUS[0]}"
                if (( gl_rc != 0 && gl_rc != 1 )); then
                    gl_err=$gl_rc
                fi
                local part_count
                part_count="$(count_json_array_findings "$gl_file")"
                [[ "$part_count" =~ ^[0-9]+$ ]] || part_count=0
                gl_total=$((gl_total + part_count))
            done

            echo "## gitleaks" >> "$report"
            if (( gl_err != 0 )) && (( gl_total == 0 )); then
                echo "Error: \`gitleaks\` failed (exit code: $gl_err). See \`gitleaks_log.txt\`." >> "$report"
                gl_status="failed"
            elif (( gl_total > 0 )); then
                echo "Findings: **$gl_total** (see \`gitleaks_results.json\` and \`gitleaks_native_results.json\` if present)." >> "$report"
                gl_status="$gl_total"
            else
                echo "No findings." >> "$report"
                gl_status="0"
            fi
            echo "" >> "$report"
        else
            {
                echo "## gitleaks"
                echo "Skipped (tool not installed)."
                echo ""
            } >> "$report"
        fi
    else
        echo "[!] Skipping gitleaks (no decompiled or extracted directories available)."
        {
            echo "## gitleaks"
            echo "Skipped (no extracted files to scan)."
            echo ""
        } >> "$report"
    fi

    # ---------- 5) Custom grep ----------
    echo ""
    echo "===== [5/6] grep (Custom Patterns) ====="
    local grep_raw="$outdir/grep_results_raw.txt"
    local grep_filt="$outdir/grep_results.txt"
    local secret_pattern='api[_-]?key|client[_-]?secret|secret[_-]?key|secret|token|password|passwd|bearer|authorization|x-api-key|internal\.|\.amazonaws\.com|firebaseio\.com|firebaseapp\.com|AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}|sk_(live|test)_[0-9A-Za-z]{16,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----'

    if [[ "$jadx_ready" -eq 1 ]]; then
        if ensure_tool grep; then
            grep -rniE -e "$secret_pattern" "$jadx_dir" \
                --include="*.java" --include="*.kt" --include="*.xml" \
                --include="*.json" --include="*.properties" --include="*.js" \
                --include="*.bundle" --include="*.yaml" --include="*.yml" \
                --include="*.env" --include=".env*" --include="*.txt" \
                > "$grep_raw" 2>/dev/null || true

            local raw_matches filt_matches
            raw_matches="$(grep -cve '^[[:space:]]*$' "$grep_raw" 2>/dev/null || true)"
            [[ "$raw_matches" =~ ^[0-9]+$ ]] || raw_matches=0
            filt_matches="$(filter_grep_noise "$grep_raw" "$grep_filt")"
            [[ "$filt_matches" =~ ^[0-9]+$ ]] || filt_matches=0

            {
                echo "## Custom grep"
                if [[ "$USE_FILTER" -eq 1 ]]; then
                    echo "* Filtered matches: **$filt_matches** (\`grep_results.txt\`)"
                    echo "* Raw matches: $raw_matches (\`grep_results_raw.txt\`)"
                else
                    echo "* Raw matches (filtering disabled): **$raw_matches** (\`grep_results.txt\`)"
                fi
                echo ""
            } >> "$report"
            grep_status="$filt_matches"
        else
            {
                echo "## Custom grep"
                echo "Skipped (tool not installed)."
                echo ""
            } >> "$report"
        fi
    else
        echo "[!] Skipping grep on jadx output (directory missing or empty)."
        {
            echo "## Custom grep"
            echo "Skipped (\`jadx_output\` missing or empty)."
            echo ""
        } >> "$report"
    fi

    # ---------- 6) Native Flutter / React Native string & URL scan ----------
    echo ""
    echo "===== [6/6] Flutter / React Native Strings & URLs ====="
    if [[ -d "$native_dir" && -n "$(ls -A "$native_dir" 2>/dev/null)" ]] && ensure_tool grep; then
        local native_raw="$outdir/native_findings_raw.txt"
        local native_filt="$outdir/native_findings.txt"
        local native_urls="$outdir/native_urls.txt"

        grep -rniE -e "$secret_pattern" "$native_dir" > "$native_raw" 2>/dev/null || true
        grep -rhoiE 'https?://[A-Za-z0-9._:/?&=+%#@!-]+' "$native_dir" 2>/dev/null | sort -u > "$native_urls" || true

        local n_filt n_urls
        n_filt="$(filter_grep_noise "$native_raw" "$native_filt")"
        [[ "$n_filt" =~ ^[0-9]+$ ]] || n_filt=0
        n_urls="$(grep -cve '^[[:space:]]*$' "$native_urls" 2>/dev/null || true)"
        [[ "$n_urls" =~ ^[0-9]+$ ]] || n_urls=0

        native_status="$n_filt ($n_urls URLs)"
        {
            echo "## Flutter / React Native Analysis"
            echo "* Matching lines: **$n_filt** (\`native_findings.txt\`)"
            echo "* Unique URLs extracted: **$n_urls** (\`native_urls.txt\`)"
            echo ""
        } >> "$report"
    else
        echo "[*] No extracted Flutter/RN artifacts to scan (or grep/strings unavailable)."
    fi

    local encoded_link
    encoded_link="./$(url_encode "$dir_name")/SUMMARY_REPORT.md"
    echo "| \`$dir_name\` | $tech | $apkl_status | $th_status | $gl_status | $grep_status | $native_status | [SUMMARY_REPORT.md]($encoded_link) |" >> "$MASTER_REPORT"
    echo "[+] Finished scanning $app_name — report: $report"
}

# 8. Initialize master report & execute scans
grep_col="grep (filtered)"
[[ "$USE_FILTER" -eq 0 ]] && grep_col="grep (raw)"

{
    echo "# Secrets Hunting Master Report"
    echo "Date: $(date)"
    echo "Total APKs: ${#APK_LIST[@]}"
    echo ""
    echo "| App | Framework | apkleaks | trufflehog | gitleaks | $grep_col | Flutter/RN | Report |"
    echo "| --- | --- | --- | --- | --- | --- | --- | --- |"
} > "$MASTER_REPORT"

check_and_install_tools

TOTAL="${#APK_LIST[@]}"
IDX=1
for apk in "${APK_LIST[@]}"; do
    scan_apk "$apk" "$IDX" "$TOTAL"
    IDX=$((IDX + 1))
done

echo ""
echo "===== Completed scanning all APKs ($TOTAL) ====="
echo "[*] Master report: $MASTER_REPORT"
echo "[*] All outputs:   $BASE_OUTDIR/"
