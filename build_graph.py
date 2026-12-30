#!/usr/bin/env python3
"""
Normalize CRA, IEC 62443, ISO 27001:2022 (mappings), OWASP ASVS 5.0,
MITRE CWE-1194 (Hardware Design), and CVE v5 JSON archives into
GraphRAG-ready JSONL files: nodes.jsonl, edges.jsonl, and stats.json.

Usage:
  python3 build_graph.py                  # Default: delta CVEs (~6.5k) + all frameworks
  python3 build_graph.py --full-cve-hw    # Stream full 688MB CVE zip, keep CVEs linked to CWE-1194 hardware view
  python3 build_graph.py --full-cve-all   # Stream full 688MB CVE zip, keep ALL published CVEs
"""

import argparse
import collections
import datetime as dt
import glob
import json
import os
import re
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import yaml

MAX_ZIP_ENTRY_BYTES = 10 * 1024 * 1024       # 10 MiB per CVE JSON entry
MAX_ZIP_TOTAL_BYTES = 2 * 1024 * 1024 * 1024 # 2 GiB cumulative per archive
MAX_XML_BYTES = 100 * 1024 * 1024            # 100 MiB for cwec_latest.xml

MAX_AFFECTED = 100
MAX_VERSIONS_PER_AFFECTED = 20
MAX_AFFECTED_VERSIONS = 50
MAX_REFERENCES = 20


def select_latest_cve_zip(
    cve_dir: Path,
    cve_mode: str,
    explicit_zip: Optional[Path] = None,
) -> Path:
    """Select latest CVE archive by ISO-prefix sort, or honor explicit_zip; fail fast if missing."""
    if explicit_zip is not None:
        if not explicit_zip.exists():
            raise FileNotFoundError(f"Explicit CVE zip not found: {explicit_zip}")
        return explicit_zip
    pattern = "*_all_CVEs_at_midnight.zip" if cve_mode in ("full_hw_only", "full_all") else "*_delta_CVEs_at_0400Z.zip"
    matches = sorted(p for p in cve_dir.glob(pattern) if p.is_file())
    if not matches:
        raise FileNotFoundError(f"No CVE archive matching '{pattern}' found in {cve_dir}")
    return matches[-1]


def atomic_write_text(path: Path, content: str) -> None:
    """Atomically write text to path via same-directory temp file + os.replace()."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def parse_cve_record(raw: Dict[str, Any], hw_cwes: Set[str]) -> Optional[Dict[str, Any]]:
    """Parse CVE v5 record merging containers.cna with containers.adp without dropping cna values."""
    meta = raw.get("cveMetadata") or {}
    cve_id = meta.get("cveId")
    if not cve_id or meta.get("state") == "REJECTED":
        return None
    containers = raw.get("containers") or {}
    cna = containers.get("cna") or {}
    adps = containers.get("adp") or []
    if not isinstance(adps, list):
        adps = []

    # Collect CWEs from CNA + ADP
    cwe_ids: List[str] = []
    pt_sources = [cna.get("problemTypes") or []] + [
        (a.get("problemTypes") or []) for a in adps if isinstance(a, dict)
    ]
    for pts in pt_sources:
        for pt in pts:
            for desc in (pt.get("descriptions") or []):
                cid = desc.get("cweId")
                if cid and re.match(r"^CWE-\d+$", cid):
                    cwe_ids.append(cid)
                elif desc.get("description"):
                    m = re.search(r"(CWE-\d+)", desc["description"])
                    if m:
                        cwe_ids.append(m.group(1))
    cwe_ids = sorted(set(cwe_ids))

    # Extract English description (prefer CNA, fallback to ADP)
    en_desc = ""
    for src in [cna] + [a for a in adps if isinstance(a, dict)]:
        for d in src.get("descriptions") or []:
            if (d.get("lang") or "").lower().startswith("en") and (d.get("value") or "").strip():
                en_desc = (d.get("value") or "").strip()
                break
        if en_desc:
            break

    # Extract CVSS metrics (prefer CNA, fill from ADP if CNA missing) + KEV flag
    cvss_score: Optional[float] = None
    cvss_severity: Optional[str] = None
    cvss_vector: Optional[str] = None
    is_kev = False
    metric_sources = [cna.get("metrics") or []] + [
        (a.get("metrics") or []) for a in adps if isinstance(a, dict)
    ]
    for metrics in metric_sources:
        for m in metrics:
            if not isinstance(m, dict):
                continue
            if "other" in m and isinstance(m["other"], dict):
                if str(m["other"].get("type", "")).lower() == "kev":
                    is_kev = True
            if cvss_score is None:
                for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
                    if k in m and isinstance(m[k], dict) and m[k].get("baseScore") is not None:
                        cvss_score = float(m[k]["baseScore"])
                        cvss_severity = m[k].get("baseSeverity")
                        cvss_vector = m[k].get("vectorString")
                        break
    if cvss_score is not None and not cvss_severity:
        if cvss_score >= 9.0:
            cvss_severity = "CRITICAL"
        elif cvss_score >= 7.0:
            cvss_severity = "HIGH"
        elif cvss_score >= 4.0:
            cvss_severity = "MEDIUM"
        else:
            cvss_severity = "LOW"

    # Merge affected list (CNA first, then ADP) with bounded cap
    affected_all: List[Dict[str, Any]] = []
    for src in [cna] + [a for a in adps if isinstance(a, dict)]:
        for af in src.get("affected") or []:
            if isinstance(af, dict):
                affected_all.append(af)
            if len(affected_all) >= MAX_AFFECTED:
                break
        if len(affected_all) >= MAX_AFFECTED:
            break

    affected_versions: List[str] = []
    for af in affected_all:
        prod_lbl = (af.get("product") or "").strip()
        for ver in (af.get("versions") or [])[:MAX_VERSIONS_PER_AFFECTED]:
            status = ver.get("status") or ""
            if status and status.lower() != "affected":
                continue
            vstr = str(ver.get("version") or "").strip()
            lt = ver.get("lessThan") or ver.get("lessThanOrEqual")
            op = "<" if ver.get("lessThan") else "<="
            if lt and vstr and vstr not in ("0", "unspecified", "n/a"):
                spec = f"{vstr}..{op}{lt}"
            elif lt:
                spec = f"{op}{lt}"
            elif vstr:
                spec = vstr
            else:
                continue
            entry = f"{prod_lbl}: {spec}" if prod_lbl else spec
            if entry not in affected_versions:
                affected_versions.append(entry)
            if len(affected_versions) >= MAX_AFFECTED_VERSIONS:
                break
        if len(affected_versions) >= MAX_AFFECTED_VERSIONS:
            break

    # References (CNA first, then ADP) capped at MAX_REFERENCES
    references: List[str] = []
    for src in [cna] + [a for a in adps if isinstance(a, dict)]:
        for ref in src.get("references") or []:
            url = (ref.get("url") or "").strip() if isinstance(ref, dict) else ""
            if url and url not in references:
                references.append(url)
            if len(references) >= MAX_REFERENCES:
                break
        if len(references) >= MAX_REFERENCES:
            break

    return {
        "cve_id": cve_id,
        "description": en_desc[:1200],
        "date_published": meta.get("datePublished"),
        "date_updated": meta.get("dateUpdated"),
        "cvss_score": cvss_score,
        "severity": cvss_severity,
        "cvss_vector": cvss_vector,
        "is_kev": is_kev,
        "cwe_ids": cwe_ids,
        "affected": affected_all,
        "affected_versions": affected_versions,
        "references": references,
        "has_hardware_cwe": any(c in hw_cwes for c in cwe_ids),
    }

BASE_DIR = Path(__file__).resolve().parent / "cra-datasets"
LIBS_DIR = BASE_DIR / "ciso-assistant-frameworks" / "backend" / "library" / "libraries"
OUT_DIR = Path(__file__).resolve().parent / "graph-output"

FRAMEWORK_FILES = [
    ("cra-regulation-annexes.yaml", "CRA"),
    ("cra-regulation-manufacturers.yaml", "CRA"),
    ("enisa-sme-cra-maturity.yaml", "CRA"),
    ("iec-62443-4-1-2018.yaml", "IEC-62443"),
    ("iec-62443-4-2-2019.yaml", "IEC-62443"),
    ("iec-62443-3-3-2013.yaml", "IEC-62443"),
    ("iso27001-2022.yaml", "ISO-27001"),
]

MAPPING_FILES = [
    "mapping-cra-regulation-annexes-and-iso27001-2022.yaml",
]


class GraphBuilder:
    def __init__(self) -> None:
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.edges: List[Dict[str, Any]] = []
        self._edge_keys: Set[Tuple[str, str, str]] = set()

    def add_node(self, node_id: str, label: str, **props: Any) -> None:
        existing = self.nodes.get(node_id)
        clean_props = {k: v for k, v in props.items() if v is not None and v != ""}
        if existing is None:
            self.nodes[node_id] = {"id": node_id, "label": label, **clean_props}
        else:
            # Clear stub flag when richer data arrives
            if existing.get("stub") is True and clean_props.get("stub") is not True and clean_props.get("description"):
                existing.pop("stub", None)
            # Merge missing or richer fields without clobbering primary label/data
            for k, v in clean_props.items():
                if k == "in_hw_view" and v is True:
                    existing[k] = True
                elif k not in existing or existing[k] in (None, "", []):
                    existing[k] = v

    def add_edge(self, source: str, target: str, rel: str, **props: Any) -> None:
        key = (source, target, rel)
        if key in self._edge_keys:
            return
        self._edge_keys.add(key)
        clean_props = {k: v for k, v in props.items() if v is not None and v != ""}
        self.edges.append({"source": source, "target": target, "type": rel, **clean_props})

    def load_ciso_frameworks(self) -> None:
        for filename, domain in FRAMEWORK_FILES:
            path = LIBS_DIR / filename
            if not path.exists():
                print(f"[warn] missing framework file: {path}", file=sys.stderr)
                continue
            with path.open("r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
            objs = data.get("objects") or {}
            frameworks: List[Dict[str, Any]] = []
            if "framework" in objs and isinstance(objs["framework"], dict):
                frameworks = [objs["framework"]]
            elif "frameworks" in objs and isinstance(objs["frameworks"], list):
                frameworks = objs["frameworks"]

            for fw in frameworks:
                fw_urn = fw.get("urn") or data.get("urn") or f"fw:{filename}"
                self.add_node(
                    fw_urn,
                    "Framework",
                    ref_id=fw.get("ref_id") or data.get("ref_id"),
                    name=fw.get("name") or data.get("name"),
                    description=(fw.get("description") or data.get("description") or "")[:1000],
                    domain=domain,
                    version=str(data.get("version") or ""),
                    source_file=filename,
                )
                for rn in fw.get("requirement_nodes") or []:
                    rn_urn = rn.get("urn")
                    if not rn_urn:
                        continue
                    self.add_node(
                        rn_urn,
                        "Requirement",
                        ref_id=rn.get("ref_id"),
                        name=rn.get("name"),
                        description=rn.get("description"),
                        depth=rn.get("depth"),
                        assessable=rn.get("assessable"),
                        framework=fw.get("ref_id") or data.get("ref_id"),
                        domain=domain,
                        source_file=filename,
                    )
                    parent_urn = rn.get("parent_urn")
                    if parent_urn:
                        self.add_edge(rn_urn, parent_urn, "CHILD_OF")
                    else:
                        self.add_edge(fw_urn, rn_urn, "HAS_REQUIREMENT")

    def load_ciso_mappings(self) -> None:
        for filename in MAPPING_FILES:
            path = LIBS_DIR / filename
            if not path.exists():
                print(f"[warn] missing mapping file: {path}", file=sys.stderr)
                continue
            with path.open("r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
            objs = data.get("objects") or {}
            mapping_sets: List[Dict[str, Any]] = []
            if "requirement_mapping_set" in objs:
                mapping_sets = [objs["requirement_mapping_set"]]
            elif "requirement_mapping_sets" in objs:
                mapping_sets = objs["requirement_mapping_sets"]

            for ms in mapping_sets:
                for m in ms.get("requirement_mappings") or []:
                    src = m.get("source_requirement_urn")
                    tgt = m.get("target_requirement_urn")
                    if not src or not tgt:
                        continue
                    # Ensure endpoints exist if referencing an unloaded framework
                    if src not in self.nodes:
                        self.add_node(src, "Requirement", stub=True, source_file=filename)
                    if tgt not in self.nodes:
                        self.add_node(tgt, "Requirement", stub=True, source_file=filename)
                    self.add_edge(
                        src,
                        tgt,
                        "MAPS_TO",
                        relationship=m.get("relationship"),
                        rationale=m.get("rationale"),
                        source_file=filename,
                    )

    def load_owasp_asvs(self) -> None:
        asvs_path = BASE_DIR / "owasp" / "ASVS" / "5.0" / "docs_en" / "OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json"
        if not asvs_path.exists():
            print(f"[warn] missing ASVS file: {asvs_path}", file=sys.stderr)
            return

        fw_id = "owasp:asvs:5.0.0"
        self.add_node(
            fw_id,
            "Framework",
            ref_id="OWASP-ASVS-5.0",
            name="OWASP Application Security Verification Standard 5.0.0",
            domain="OWASP",
            version="5.0.0",
            source_file="OWASP_ASVS_5.0.0_en.flat.json",
        )

        with asvs_path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        for req in data.get("requirements") or []:
            ch_id = req.get("chapter_id")
            sec_id = req.get("section_id")
            req_id = req.get("req_id")
            if not req_id:
                continue
            ch_node = f"owasp:asvs:5.0:{ch_id}"
            sec_node = f"owasp:asvs:5.0:{sec_id}"
            req_node = f"owasp:asvs:5.0:{req_id}"

            self.add_node(ch_node, "ASVSChapter", ref_id=ch_id, name=req.get("chapter_name"), domain="OWASP")
            self.add_edge(fw_id, ch_node, "HAS_CHAPTER")

            self.add_node(sec_node, "ASVSSection", ref_id=sec_id, name=req.get("section_name"), domain="OWASP")
            self.add_edge(ch_node, sec_node, "HAS_SECTION")

            self.add_node(
                req_node,
                "ASVSRequirement",
                ref_id=req_id,
                description=req.get("req_description"),
                level=str(req.get("L") or ""),
                domain="OWASP",
                source_file="OWASP_ASVS_5.0.0_en.flat.json",
            )
            self.add_edge(sec_node, req_node, "HAS_REQUIREMENT")

        # Load ASVS 5.0 -> CWE mapping
        map_path = BASE_DIR / "owasp" / "ASVS" / "5.0" / "mappings" / "v5.0.be_cwe_mapping.json"
        if map_path.exists():
            with map_path.open("r", encoding="utf-8") as fh:
                cwe_map = json.load(fh)
            for key, cwe_num in cwe_map.items():
                # key looks like "v5.0.be-1.2.4" -> req_id "V1.2.4"
                m = re.search(r"(\d+\.\d+\.\d+)$", str(key))
                if not m or cwe_num is None:
                    continue
                req_node = f"owasp:asvs:5.0:V{m.group(1)}"
                cwe_id = f"CWE-{str(cwe_num).strip()}"
                if req_node not in self.nodes:
                    continue
                self.add_node(cwe_id, "CWE", ref_id=cwe_id, in_hw_view=False, domain="Weakness")
                self.add_edge(req_node, cwe_id, "ADDRESSES_CWE", source_file="v5.0.be_cwe_mapping.json")

    def load_cwe_hardware(self) -> Set[str]:
        xml_path = BASE_DIR / "hardware" / "cwe" / "1194.xml"
        hw_cwes: Set[str] = set()
        if not xml_path.exists():
            print(f"[warn] missing CWE-1194 xml: {xml_path}", file=sys.stderr)
            return hw_cwes

    def load_cwe_catalog(self, cwe_dir: Optional[Path] = None) -> bool:
        """Load full MITRE CWE catalog (cwec_latest.xml) preserving in_hw_view; return cwe_fallback_used."""
        target_dir = cwe_dir or (BASE_DIR / "hardware" / "cwe")
        xml_path = target_dir / "cwec_latest.xml"
        if not xml_path.exists():
            print(f"[warn] missing CWE catalog xml: {xml_path} (falling back to 1194.xml)", file=sys.stderr)
            return True
        if xml_path.stat().st_size > MAX_XML_BYTES:
            print(f"[warn] CWE catalog xml exceeds cap ({MAX_XML_BYTES} bytes): {xml_path}", file=sys.stderr)
            return True
        try:
            tree = ET.parse(xml_path)
            root = tree.getroot()
        except (ET.ParseError, OSError) as exc:
            print(f"[warn] invalid CWE catalog xml ({exc}); falling back to 1194.xml", file=sys.stderr)
            return True

        ns_match = re.match(r"\{([^}]+)\}", root.tag)
        ns = f"{{{ns_match.group(1)}}}" if ns_match else ""
        weaknesses = root.find(f"{ns}Weaknesses")
        if weaknesses is None:
            return True

        rel_buffer: List[Tuple[str, str, str]] = []
        for w in weaknesses.findall(f"{ns}Weakness"):
            wid = w.attrib.get("ID")
            if not wid:
                continue
            cwe_id = f"CWE-{wid}"
            desc_el = w.find(f"{ns}Description")
            desc = "".join(desc_el.itertext()).strip() if desc_el is not None else ""
            existing = self.nodes.get(cwe_id)
            preserve_hw = bool(existing and existing.get("in_hw_view") is True)
            domain = "Hardware" if preserve_hw else "Weakness"
            self.add_node(
                cwe_id,
                "CWE",
                ref_id=cwe_id,
                name=w.attrib.get("Name"),
                abstraction=w.attrib.get("Abstraction"),
                status=w.attrib.get("Status"),
                description=desc[:1500],
                in_hw_view=preserve_hw,
                domain=domain,
                source_file="cwec_latest.xml",
            )
            rws = w.find(f"{ns}Related_Weaknesses")
            if rws is not None:
                for rw in rws.findall(f"{ns}Related_Weakness"):
                    target_num = rw.attrib.get("CWE_ID")
                    nature = rw.attrib.get("Nature") or "Related"
                    if target_num:
                        rel_buffer.append((cwe_id, f"CWE-{target_num}", nature))

        for src, tgt, nature in rel_buffer:
            if tgt not in self.nodes:
                self.add_node(tgt, "CWE", ref_id=tgt, in_hw_view=False, domain="Weakness", stub=True)
            self.add_edge(src, tgt, "RELATED_WEAKNESS", nature=nature)
        return False

    def load_guidance_docs(self, base_dir: Optional[Path] = None) -> int:
        """Load OWASP CheatSheetSeries, FSTM, and ISTG markdown guides with stable IDs."""
        root_dir = base_dir or BASE_DIR
        sources = [
            (root_dir / "owasp" / "CheatSheetSeries" / "cheatsheets", "cheatsheet", "OWASP"),
            (root_dir / "hardware" / "owasp-fstm", "fstm", "Hardware"),
            (root_dir / "hardware" / "owasp-istg", "istg", "Hardware"),
        ]
        loaded = 0
        for src_dir, prefix, domain in sources:
            if not src_dir.exists():
                continue
            for md_path in sorted(src_dir.rglob("*.md")):
                if md_path.name.lower() in ("readme.md", "contributing.md", "license.md"):
                    continue
                rel_path = str(md_path.relative_to(root_dir))
                slug = re.sub(r"[^a-z0-9]+", "-", md_path.stem.lower()).strip("-") or "doc"
                nid = f"{prefix}:{slug}"
                try:
                    snippet = md_path.read_text(encoding="utf-8", errors="ignore")[:800].strip()
                except OSError:
                    continue
                title = md_path.stem.replace("_", " ").replace("-", " ").strip()
                for line in snippet.splitlines():
                    if line.startswith("# "):
                        title = line[2:].strip()[:200]
                        break
                self.add_node(
                    nid,
                    "Guidance",
                    ref_id=nid,
                    name=title,
                    description=snippet[:600],
                    domain=domain,
                    path=rel_path,
                    source_file=md_path.name,
                )
                loaded += 1
        return loaded

        tree = ET.parse(xml_path)
        root = tree.getroot()
        ns_match = re.match(r"\{([^}]+)\}", root.tag)
        ns = f"{{{ns_match.group(1)}}}" if ns_match else ""

        weaknesses = root.find(f"{ns}Weaknesses")
        if weaknesses is None:
            return hw_cwes

    def load_cwe_catalog(self, cwe_dir: Optional[Path] = None) -> bool:
        """Load full MITRE CWE catalog (cwec_latest.xml) preserving in_hw_view; return cwe_fallback_used."""
        target_dir = cwe_dir or (BASE_DIR / "hardware" / "cwe")
        xml_path = target_dir / "cwec_latest.xml"
        if not xml_path.exists():
            print(f"[warn] missing CWE catalog xml: {xml_path} (falling back to 1194.xml)", file=sys.stderr)
            return True
        if xml_path.stat().st_size > MAX_XML_BYTES:
            print(f"[warn] CWE catalog xml exceeds cap ({MAX_XML_BYTES} bytes): {xml_path}", file=sys.stderr)
            return True
        try:
            tree = ET.parse(xml_path)
            root = tree.getroot()
        except (ET.ParseError, OSError) as exc:
            print(f"[warn] invalid CWE catalog xml ({exc}); falling back to 1194.xml", file=sys.stderr)
            return True

        ns_match = re.match(r"\{([^}]+)\}", root.tag)
        ns = f"{{{ns_match.group(1)}}}" if ns_match else ""
        weaknesses = root.find(f"{ns}Weaknesses")
        if weaknesses is None:
            return True

        rel_buffer: List[Tuple[str, str, str]] = []
        for w in weaknesses.findall(f"{ns}Weakness"):
            wid = w.attrib.get("ID")
            if not wid:
                continue
            cwe_id = f"CWE-{wid}"
            desc_el = w.find(f"{ns}Description")
            desc = "".join(desc_el.itertext()).strip() if desc_el is not None else ""
            existing = self.nodes.get(cwe_id)
            preserve_hw = bool(existing and existing.get("in_hw_view") is True)
            domain = "Hardware" if preserve_hw else "Weakness"
            self.add_node(
                cwe_id,
                "CWE",
                ref_id=cwe_id,
                name=w.attrib.get("Name"),
                abstraction=w.attrib.get("Abstraction"),
                status=w.attrib.get("Status"),
                description=desc[:1500],
                in_hw_view=preserve_hw,
                domain=domain,
                source_file="cwec_latest.xml",
            )
            rws = w.find(f"{ns}Related_Weaknesses")
            if rws is not None:
                for rw in rws.findall(f"{ns}Related_Weakness"):
                    target_num = rw.attrib.get("CWE_ID")
                    nature = rw.attrib.get("Nature") or "Related"
                    if target_num:
                        rel_buffer.append((cwe_id, f"CWE-{target_num}", nature))

        for src, tgt, nature in rel_buffer:
            if tgt not in self.nodes:
                self.add_node(tgt, "CWE", ref_id=tgt, in_hw_view=False, domain="Weakness", stub=True)
            self.add_edge(src, tgt, "RELATED_WEAKNESS", nature=nature)
        return False

    def load_guidance_docs(self, base_dir: Optional[Path] = None) -> int:
        """Load OWASP CheatSheetSeries, FSTM, and ISTG markdown guides with stable IDs."""
        root_dir = base_dir or BASE_DIR
        sources = [
            (root_dir / "owasp" / "CheatSheetSeries" / "cheatsheets", "cheatsheet", "OWASP"),
            (root_dir / "hardware" / "owasp-fstm", "fstm", "Hardware"),
            (root_dir / "hardware" / "owasp-istg", "istg", "Hardware"),
        ]
        loaded = 0
        for src_dir, prefix, domain in sources:
            if not src_dir.exists():
                continue
            for md_path in sorted(src_dir.rglob("*.md")):
                if md_path.name.lower() in ("readme.md", "contributing.md", "license.md"):
                    continue
                rel_path = str(md_path.relative_to(root_dir))
                slug = re.sub(r"[^a-z0-9]+", "-", md_path.stem.lower()).strip("-") or "doc"
                nid = f"{prefix}:{slug}"
                try:
                    snippet = md_path.read_text(encoding="utf-8", errors="ignore")[:800].strip()
                except OSError:
                    continue
                title = md_path.stem.replace("_", " ").replace("-", " ").strip()
                for line in snippet.splitlines():
                    if line.startswith("# "):
                        title = line[2:].strip()[:200]
                        break
                self.add_node(
                    nid,
                    "Guidance",
                    ref_id=nid,
                    name=title,
                    description=snippet[:600],
                    domain=domain,
                    path=rel_path,
                    source_file=md_path.name,
                )
                loaded += 1
        return loaded

        rel_buffer: List[Tuple[str, str, str]] = []
        for w in weaknesses.findall(f"{ns}Weakness"):
            wid = w.attrib.get("ID")
            if not wid:
                continue
            cwe_id = f"CWE-{wid}"
            hw_cwes.add(cwe_id)
            desc_el = w.find(f"{ns}Description")
            desc = "".join(desc_el.itertext()).strip() if desc_el is not None else ""
            self.add_node(
                cwe_id,
                "CWE",
                ref_id=cwe_id,
                name=w.attrib.get("Name"),
                abstraction=w.attrib.get("Abstraction"),
                status=w.attrib.get("Status"),
                description=desc[:1500],
                in_hw_view=True,
                domain="Hardware",
                source_file="1194.xml",
            )
            rws = w.find(f"{ns}Related_Weaknesses")
            if rws is not None:
                for rw in rws.findall(f"{ns}Related_Weakness"):
                    target_num = rw.attrib.get("CWE_ID")
                    nature = rw.attrib.get("Nature") or "Related"
                    if target_num:
                        rel_buffer.append((cwe_id, f"CWE-{target_num}", nature))

        for src, tgt, nature in rel_buffer:
            if tgt not in self.nodes:
                self.add_node(tgt, "CWE", ref_id=tgt, in_hw_view=False, domain="Weakness", stub=True)
            self.add_edge(src, tgt, "RELATED_WEAKNESS", nature=nature)

        return hw_cwes

    def load_cwe_catalog(self, cwe_dir: Optional[Path] = None) -> bool:
        """Load full MITRE CWE catalog (cwec_latest.xml) preserving in_hw_view; return cwe_fallback_used."""
        target_dir = cwe_dir or (BASE_DIR / "hardware" / "cwe")
        xml_path = target_dir / "cwec_latest.xml"
        if not xml_path.exists():
            print(f"[warn] missing CWE catalog xml: {xml_path} (falling back to 1194.xml)", file=sys.stderr)
            return True
        if xml_path.stat().st_size > MAX_XML_BYTES:
            print(f"[warn] CWE catalog xml exceeds cap ({MAX_XML_BYTES} bytes): {xml_path}", file=sys.stderr)
            return True
        try:
            tree = ET.parse(xml_path)
            root = tree.getroot()
        except (ET.ParseError, OSError) as exc:
            print(f"[warn] invalid CWE catalog xml ({exc}); falling back to 1194.xml", file=sys.stderr)
            return True

        ns_match = re.match(r"\{([^}]+)\}", root.tag)
        ns = f"{{{ns_match.group(1)}}}" if ns_match else ""
        weaknesses = root.find(f"{ns}Weaknesses")
        if weaknesses is None:
            return True

        rel_buffer: List[Tuple[str, str, str]] = []
        for w in weaknesses.findall(f"{ns}Weakness"):
            wid = w.attrib.get("ID")
            if not wid:
                continue
            cwe_id = f"CWE-{wid}"
            desc_el = w.find(f"{ns}Description")
            desc = "".join(desc_el.itertext()).strip() if desc_el is not None else ""
            existing = self.nodes.get(cwe_id)
            preserve_hw = bool(existing and existing.get("in_hw_view") is True)
            domain = "Hardware" if preserve_hw else "Weakness"
            self.add_node(
                cwe_id,
                "CWE",
                ref_id=cwe_id,
                name=w.attrib.get("Name"),
                abstraction=w.attrib.get("Abstraction"),
                status=w.attrib.get("Status"),
                description=desc[:1500],
                in_hw_view=preserve_hw,
                domain=domain,
                source_file="cwec_latest.xml",
            )
            rws = w.find(f"{ns}Related_Weaknesses")
            if rws is not None:
                for rw in rws.findall(f"{ns}Related_Weakness"):
                    target_num = rw.attrib.get("CWE_ID")
                    nature = rw.attrib.get("Nature") or "Related"
                    if target_num:
                        rel_buffer.append((cwe_id, f"CWE-{target_num}", nature))

        for src, tgt, nature in rel_buffer:
            if tgt not in self.nodes:
                self.add_node(tgt, "CWE", ref_id=tgt, in_hw_view=False, domain="Weakness", stub=True)
            self.add_edge(src, tgt, "RELATED_WEAKNESS", nature=nature)
        return False

    def load_guidance_docs(self, base_dir: Optional[Path] = None) -> int:
        """Load OWASP CheatSheetSeries, FSTM, and ISTG markdown guides with stable IDs."""
        root_dir = base_dir or BASE_DIR
        sources = [
            (root_dir / "owasp" / "CheatSheetSeries" / "cheatsheets", "cheatsheet", "OWASP"),
            (root_dir / "hardware" / "owasp-fstm", "fstm", "Hardware"),
            (root_dir / "hardware" / "owasp-istg", "istg", "Hardware"),
        ]
        loaded = 0
        for src_dir, prefix, domain in sources:
            if not src_dir.exists():
                continue
            for md_path in sorted(src_dir.rglob("*.md")):
                if md_path.name.lower() in ("readme.md", "contributing.md", "license.md"):
                    continue
                rel_path = str(md_path.relative_to(root_dir))
                slug = re.sub(r"[^a-z0-9]+", "-", md_path.stem.lower()).strip("-") or "doc"
                nid = f"{prefix}:{slug}"
                try:
                    snippet = md_path.read_text(encoding="utf-8", errors="ignore")[:800].strip()
                except OSError:
                    continue
                title = md_path.stem.replace("_", " ").replace("-", " ").strip()
                for line in snippet.splitlines():
                    if line.startswith("# "):
                        title = line[2:].strip()[:200]
                        break
                self.add_node(
                    nid,
                    "Guidance",
                    ref_id=nid,
                    name=title,
                    description=snippet[:600],
                    domain=domain,
                    path=rel_path,
                    source_file=md_path.name,
                )
                loaded += 1
        return loaded

    def load_domain_bridges(self) -> int:
        """
        Add explicit semantic bridge edges linking CRA Annex I / IV requirements
        to OWASP ASVS 5.0 Chapters and IEC 62443-4-2 requirements.
        Marked with rationale='curated_domain_bridge' so downstream queries
        can distinguish authoritative EUR-Lex/CISO mappings from cross-domain bridges.
        """
        cra_prefix = "urn:intuitem:risk:req_node:cra-resolution-annexes:"
        iec_prefix = "urn:intuitem:risk:req_node:iec-62443-4-2-2019:"
        asvs_prefix = "owasp:asvs:5.0:"

        bridges = [
            # CRA Annex I Part I -> OWASP ASVS 5.0 Chapters
            ("1.1.2.a", f"{asvs_prefix}V15", "No known exploitable vulnerabilities / secure coding"),
            ("1.1.2.b", f"{asvs_prefix}V13", "Secure by default configuration"),
            ("1.1.2.c", f"{asvs_prefix}V13", "Security updates & configuration management"),
            ("1.1.2.d", f"{asvs_prefix}V6", "Authentication"),
            ("1.1.2.d", f"{asvs_prefix}V7", "Session management"),
            ("1.1.2.d", f"{asvs_prefix}V8", "Authorization"),
            ("1.1.2.d", f"{asvs_prefix}V9", "Self-contained tokens"),
            ("1.1.2.d", f"{asvs_prefix}V10", "OAuth and OIDC"),
            ("1.1.2.e", f"{asvs_prefix}V11", "Confidentiality via cryptography"),
            ("1.1.2.e", f"{asvs_prefix}V12", "Confidentiality via secure communication"),
            ("1.1.2.e", f"{asvs_prefix}V14", "Data protection"),
            ("1.1.2.f", f"{asvs_prefix}V11", "Integrity via cryptography"),
            ("1.1.2.f", f"{asvs_prefix}V12", "Integrity in transit"),
            ("1.1.2.f", f"{asvs_prefix}V1", "Encoding and sanitization"),
            ("1.1.2.f", f"{asvs_prefix}V2", "Validation and business logic"),
            ("1.1.2.g", f"{asvs_prefix}V14", "Data minimization / protection"),
            ("1.1.2.h", f"{asvs_prefix}V4", "Availability of APIs & web services"),
            ("1.1.2.i", f"{asvs_prefix}V15", "Minimise negative impact / architecture"),
            ("1.1.2.j", f"{asvs_prefix}V4", "Limit attack surfaces (API)"),
            ("1.1.2.j", f"{asvs_prefix}V3", "Limit attack surfaces (Web frontend)"),
            ("1.1.2.j", f"{asvs_prefix}V5", "Limit attack surfaces (File handling)"),
            ("1.1.2.k", f"{asvs_prefix}V15", "Exploitation mitigation mechanisms"),
            ("1.1.2.l", f"{asvs_prefix}V16", "Security logging and error handling"),
            ("1.1.2.m", f"{asvs_prefix}V14", "Secure data deletion / protection"),
            ("1.2.3", f"{asvs_prefix}V15", "Regular security tests and reviews"),

            # CRA Annex I Part I & II -> IEC 62443-4-2 (incl. Hardware / Embedded EDR)
            ("1.1.2.b", f"{iec_prefix}cr-7.6", "Secure by default configuration"),
            ("1.1.2.b", f"{iec_prefix}cr-7.7", "Least functionality"),
            ("1.1.2.c", f"{iec_prefix}edr-3.10", "Support for updates (embedded/hardware)"),
            ("1.1.2.d", f"{iec_prefix}5", "FR 1 - Identification and authentication control"),
            ("1.1.2.d", f"{iec_prefix}ccsc-3", "Least privilege"),
            ("1.1.2.e", f"{iec_prefix}cr-1.8", "PKI certificates / confidentiality"),
            ("1.1.2.f", f"{iec_prefix}edr-3.14", "Integrity of boot process (embedded/hardware)"),
            ("1.1.2.f", f"{iec_prefix}edr-3.12", "Product supplier roots of trust"),
            ("1.1.2.h", f"{iec_prefix}11", "FR 7 - Resource availability"),
            ("1.1.2.j", f"{iec_prefix}edr-2.13", "Restrict physical diagnostic/debug interfaces (JTAG/UART)"),
            ("1.1.2.j", f"{iec_prefix}cr-1.13", "Access via untrusted networks"),
            ("1.1.2.k", f"{iec_prefix}edr-3.11", "Physical tamper resistance and detection"),
            ("1.1.2.l", f"{iec_prefix}cr-6.1", "Audit log accessibility"),
            ("1.1.2.l", f"{iec_prefix}cr-6.2", "Continuous monitoring"),
            ("1.2.1", f"{iec_prefix}cr-7.8", "Component inventory / SBOM"),
            ("1.2.2", f"{iec_prefix}ccsc-4", "Software development / vulnerability handling"),
            ("1.2.7", f"{iec_prefix}edr-3.10", "Secure update distribution (embedded/hardware)"),

            # CRA Annex IV Critical Hardware -> IEC 62443-4-2 Hardware EDR
            ("4.1", f"{iec_prefix}edr-3.11", "Hardware security boxes -> tamper resistance"),
            ("4.3", f"{iec_prefix}edr-3.11", "Smartcards/secure elements -> tamper resistance"),
            ("4.3", f"{iec_prefix}edr-3.12", "Smartcards/secure elements -> root of trust"),
        ]

        added = 0
        for cra_suf, target_id, note in bridges:
            src_id = f"{cra_prefix}{cra_suf}"
            if src_id in self.nodes and target_id in self.nodes:
                self.add_edge(
                    src_id,
                    target_id,
                    "BRIDGES_TO",
                    rationale="curated_domain_bridge",
                    note=note,
                )
                added += 1

        # Link IEC 62443-4-2 hardware EDR nodes to CWE-1194 Hardware Design view
        hw_view_id = "CWE-1194"
        if hw_view_id not in self.nodes:
            self.add_node(
                hw_view_id,
                "CWEView",
                ref_id="CWE-1194",
                name="Hardware Design",
                domain="Hardware",
                in_hw_view=True,
                source_file="1194.xml",
            )
            for nid, nd in list(self.nodes.items()):
                if nd.get("label") == "CWE" and nd.get("in_hw_view") is True and nid != hw_view_id:
                    self.add_edge(hw_view_id, nid, "CONTAINS_WEAKNESS")
        for iec_suf, note in [
            ("edr-2.13", "Physical debug/test interfaces -> Hardware CWE view"),
            ("edr-3.11", "Physical tamper resistance -> Hardware CWE view"),
            ("edr-3.12", "Roots of trust -> Hardware CWE view"),
            ("edr-3.14", "Secure boot integrity -> Hardware CWE view"),
        ]:
            src_id = f"{iec_prefix}{iec_suf}"
            if src_id in self.nodes:
                self.add_edge(src_id, hw_view_id, "BRIDGES_TO", rationale="curated_domain_bridge", note=note)
                added += 1

        return added

    def load_cves(self, zip_path: Path, hw_cwes: Set[str], filter_hw_only: bool = False) -> int:
        if not zip_path.exists():
            print(f"[warn] missing CVE zip: {zip_path}", file=sys.stderr)
            return 0

        loaded = 0
        total_bytes = 0
        with zipfile.ZipFile(zip_path, "r") as zf:
            for info in zf.infolist():
                if not info.filename.endswith(".json"):
                    continue
                if info.file_size > MAX_ZIP_ENTRY_BYTES:
                    print(f"[warn] skipping oversized CVE entry {info.filename} ({info.file_size} bytes)", file=sys.stderr)
                    continue
                total_bytes += info.file_size
                if total_bytes > MAX_ZIP_TOTAL_BYTES:
                    raise RuntimeError(f"Cumulative decompressed size exceeded {MAX_ZIP_TOTAL_BYTES} bytes in {zip_path.name}")
                try:
                    raw = json.loads(zf.read(info.filename))
                except Exception:
                    continue
                parsed = parse_cve_record(raw, hw_cwes)
                if parsed is None:
                    continue
                cwe_ids = parsed["cwe_ids"]
                if filter_hw_only and not parsed["has_hardware_cwe"]:
                    continue

                cve_id = parsed["cve_id"]
                self.add_node(
                    cve_id,
                    "CVE",
                    ref_id=cve_id,
                    domain="Vulnerability",
                    description=parsed["description"],
                    date_published=parsed["date_published"],
                    date_updated=parsed["date_updated"],
                    cvss_score=parsed["cvss_score"],
                    severity=parsed["severity"],
                    cvss_vector=parsed["cvss_vector"],
                    is_kev=parsed["is_kev"] or None,
                    affected_versions=parsed["affected_versions"] or None,
                    references=parsed["references"] or None,
                    has_hardware_cwe=parsed["has_hardware_cwe"],
                    source_file=zip_path.name,
                )
                for af in parsed["affected"]:
                    vendor = (af.get("vendor") or "").strip()
                    product = (af.get("product") or "").strip()
                    if not vendor and not product:
                        continue
                    v_norm = re.sub(r"[^a-z0-9]+", "-", (vendor or "unknown").lower()).strip("-") or "unknown"
                    p_norm = re.sub(r"[^a-z0-9]+", "-", (product or "unknown").lower()).strip("-") or "unknown"
                    v_id = f"vendor:{v_norm}"
                    p_id = f"product:{v_norm}:{p_norm}"
                    if vendor and vendor.lower() not in ("n/a", "unknown", "unspecified"):
                        self.add_node(v_id, "Vendor", ref_id=v_norm, name=vendor, domain="Product")
                    if product and product.lower() not in ("n/a", "unknown", "unspecified"):
                        self.add_node(p_id, "Product", ref_id=p_norm, name=product, vendor=vendor or None, domain="Product")
                        self.add_edge(cve_id, p_id, "AFFECTS")
                        if vendor and vendor.lower() not in ("n/a", "unknown", "unspecified"):
                            self.add_edge(v_id, p_id, "PRODUCES")
                for cid in cwe_ids:
                    if cid not in self.nodes:
                        self.add_node(
                            cid,
                            "CWE",
                            ref_id=cid,
                            in_hw_view=(cid in hw_cwes),
                            domain=("Hardware" if cid in hw_cwes else "Weakness"),
                            stub=True,
                        )
                    self.add_edge(cve_id, cid, "HAS_WEAKNESS")
                loaded += 1
        return loaded

    def write_outputs(self, out_dir: Path, extra_stats: Dict[str, Any]) -> Dict[str, Any]:
        out_dir.mkdir(parents=True, exist_ok=True)
        nodes_content = "".join(json.dumps(node, ensure_ascii=False) + "\n" for node in self.nodes.values())
        edges_content = "".join(json.dumps(edge, ensure_ascii=False) + "\n" for edge in self.edges)
        atomic_write_text(out_dir / "nodes.jsonl", nodes_content)
        atomic_write_text(out_dir / "edges.jsonl", edges_content)

        node_counts = collections.Counter(n["label"] for n in self.nodes.values())
        edge_counts = collections.Counter(e["type"] for e in self.edges)
        dangling = sum(1 for e in self.edges if e["source"] not in self.nodes or e["target"] not in self.nodes)

        stats = {
            "dataset_timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
            "total_nodes": len(self.nodes),
            "total_edges": len(self.edges),
            "dangling_edges": dangling,
            "nodes_by_label": dict(node_counts.most_common()),
            "edges_by_type": dict(edge_counts.most_common()),
            "source_versions": extra_stats.pop("source_versions", {}),
            **extra_stats,
        }
        atomic_write_text(out_dir / "stats.json", json.dumps(stats, indent=2, ensure_ascii=False))
        return stats


def main() -> None:
    parser = argparse.ArgumentParser(description="Build GraphRAG JSONL from CRA/IEC/OWASP/CWE/CVE datasets")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--full-cve-hw", action="store_true", help="Stream full CVE zip, keeping only CVEs linked to CWE-1194")
    mode.add_argument("--full-cve-all", action="store_true", help="Stream full CVE zip, keeping ALL published CVEs")
    parser.add_argument("--cve-zip", type=Path, default=None, help="Explicit path to a CVE v5 zip archive")
    args = parser.parse_args()

    gb = GraphBuilder()
    print("1/5 Loading CRA, IEC 62443, and ISO 27001 frameworks & mappings...")
    gb.load_ciso_frameworks()
    gb.load_ciso_mappings()

    print("2/5 Loading OWASP ASVS 5.0 + CWE mappings...")
    gb.load_owasp_asvs()

    print("3/5 Loading MITRE CWE-1194 Hardware Design view, full CWE catalog & domain bridges...")
    hw_cwes = gb.load_cwe_hardware()
    cwe_fallback_used = gb.load_cwe_catalog()
    bridge_count = gb.load_domain_bridges()

    print("4/5 Loading OWASP CheatSheetSeries, FSTM & ISTG guidance docs...")
    guidance_count = gb.load_guidance_docs()

    cve_dir = BASE_DIR / "cve"
    if args.full_cve_all:
        cve_mode = "full_all"
        filter_hw = False
    elif args.full_cve_hw:
        cve_mode = "full_hw_only"
        filter_hw = True
    else:
        cve_mode = "delta"
        filter_hw = False

    try:
        zip_path = select_latest_cve_zip(cve_dir, cve_mode, explicit_zip=args.cve_zip)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)

    print(f"5/5 Loading CVEs ({cve_mode}) from {zip_path.name}...")
    cve_count = gb.load_cves(zip_path, hw_cwes, filter_hw_only=filter_hw)

    stats = gb.write_outputs(
        OUT_DIR,
        {
            "cve_mode": cve_mode,
            "cve_loaded": cve_count,
            "cwe_1194_count": len(hw_cwes),
            "cwe_fallback_used": cwe_fallback_used,
            "guidance_count": guidance_count,
            "domain_bridges": bridge_count,
            "source_versions": {"cve_zip": zip_path.name},
        },
    )
    print("\n=== GRAPH STATS ===")
    print(json.dumps(stats, indent=2, ensure_ascii=False))
    if stats["dangling_edges"] > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
