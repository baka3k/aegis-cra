#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA_DIR="$ROOT_DIR/cra-datasets"

mkdir -p "$DATA_DIR" "$DATA_DIR/owasp" "$DATA_DIR/sbom" "$DATA_DIR/cve" "$DATA_DIR/hardware/cwe"

sync_repo() {
  local url="$1"
  local dest="$2"
  shift 2
  if [ -d "$dest/.git" ]; then
    echo "[sync] Updating $dest..."
    git -C "$dest" pull --ff-only --quiet || git -C "$dest" fetch --depth 1 --quiet
  else
    echo "[sync] Cloning $url -> $dest..."
    if [ "$#" -gt 0 ]; then
      git clone --depth 1 --filter=blob:none --sparse "$url" "$dest"
      git -C "$dest" sparse-checkout set "$@"
    else
      git clone --depth 1 "$url" "$dest"
    fi
  fi
}

echo "=== 1/4 Syncing CRA Compliance Repositories ==="
sync_repo "https://github.com/OpenChain-Project/CRA-Compliance.git" "$DATA_DIR/OpenChain-CRA-Compliance"
sync_repo "https://github.com/zealience/Cyber-Resilience-Act.git" "$DATA_DIR/zealience-Cyber-Resilience-Act"
sync_repo "https://github.com/coolstartnow/CRA-Check.git" "$DATA_DIR/coolstartnow-CRA-Check"
sync_repo "https://github.com/intuitem/ciso-assistant-community.git" "$DATA_DIR/ciso-assistant-frameworks" backend/library/libraries

echo "=== 2/4 Syncing OWASP & SBOM Schemas ==="
sync_repo "https://github.com/OWASP/ASVS.git" "$DATA_DIR/owasp/ASVS" 5.0 4.0
sync_repo "https://github.com/OWASP/Top10.git" "$DATA_DIR/owasp/Top10"
sync_repo "https://github.com/OWASP/CheatSheetSeries.git" "$DATA_DIR/owasp/CheatSheetSeries" cheatsheets
sync_repo "https://github.com/CycloneDX/specification.git" "$DATA_DIR/sbom/CycloneDX-specification" schema
sync_repo "https://github.com/spdx/spdx-spec.git" "$DATA_DIR/sbom/spdx-spec" schemas

echo "=== 3/4 Syncing Hardware / Firmware / IoT Datasets ==="
curl -fSL -o "$DATA_DIR/hardware/cwe/1194.csv.zip" "https://cwe.mitre.org/data/csv/1194.csv.zip"
unzip -oq "$DATA_DIR/hardware/cwe/1194.csv.zip" -d "$DATA_DIR/hardware/cwe"
curl -fSL -o "$DATA_DIR/hardware/cwe/1194.xml.zip" "https://cwe.mitre.org/data/xml/views/1194.xml.zip"
unzip -oq "$DATA_DIR/hardware/cwe/1194.xml.zip" -d "$DATA_DIR/hardware/cwe"
# Atomic download & validation for full MITRE CWE catalog (cwec_latest.xml)
CWEC_ZIP="$DATA_DIR/hardware/cwe/cwec_latest.xml.zip"
CWEC_ZIP_TMP="$CWEC_ZIP.tmp"
CWEC_XML="$DATA_DIR/hardware/cwe/cwec_latest.xml"
CWEC_XML_TMP="$CWEC_XML.tmp"
echo "[sync] Downloading cwec_latest.xml.zip..."
curl --fail --location --max-time 120 -sS -o "$CWEC_ZIP_TMP" "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
unzip -tq "$CWEC_ZIP_TMP"
CWEC_MEMBER="$(unzip -Z1 "$CWEC_ZIP_TMP" | grep -E '\.xml$' | head -n 1)"
if [ -z "$CWEC_MEMBER" ]; then
  rm -f "$CWEC_ZIP_TMP"
  echo "[sync] ERROR: cwec_latest.xml.zip contains no XML file" >&2
  exit 1
fi
unzip -p "$CWEC_ZIP_TMP" "$CWEC_MEMBER" > "$CWEC_XML_TMP"
mv -f "$CWEC_ZIP_TMP" "$CWEC_ZIP"
mv -f "$CWEC_XML_TMP" "$CWEC_XML"
sync_repo "https://github.com/scriptingxss/owasp-fstm.git" "$DATA_DIR/hardware/owasp-fstm"
sync_repo "https://github.com/OWASP/owasp-istg.git" "$DATA_DIR/hardware/owasp-istg"

echo "=== 4/4 Syncing Latest CVE v5 Release Archives ==="
python3 - "$DATA_DIR/cve" <<'PY'
import json, os, sys, urllib.request

out_dir = sys.argv[1]
api_url = "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest"
with urllib.request.urlopen(api_url, timeout=30) as resp:
    rel = json.load(resp)

print(f"[sync] Latest CVE release: {rel.get('tag_name')}")
for asset in rel.get("assets", []):
    name = asset["name"]
    url = asset["browser_download_url"]
    if name.endswith("_all_CVEs_at_midnight.zip.zip"):
        local_name = name[:-4]  # strip double .zip
    elif name.endswith("_delta_CVEs_at_0400Z.zip") or name == "release_notes.md":
        local_name = name
    else:
        continue
    dest = os.path.join(out_dir, local_name)
    if os.path.exists(dest) and os.path.getsize(dest) == asset["size"]:
        print(f"[sync] Up-to-date: {local_name}")
        continue
    print(f"[sync] Downloading {local_name} ({asset['size'] / 1024 / 1024:.1f} MB)...")
    urllib.request.urlretrieve(url, dest)
PY

echo "=== Dataset sync complete ==="
