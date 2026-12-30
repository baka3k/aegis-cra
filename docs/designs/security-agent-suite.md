# Security Agent Suite trên nền `cra_security_graphrag`

* **Author:** baka3k
* **Status:** Draft
* **Date:** 2026-12-30

---

## Overview

Thiết kế hệ thống gồm **3 agent/skill tách biệt quyền hạn** sử dụng chung lớp tri thức chỉ đọc local **`cra_security_graphrag`** và trao đổi bằng một hợp đồng dữ liệu duy nhất **`SARIF 2.1.0` + `properties.cra_security`**, phục vụ 3 nhóm người dùng và 3 bề mặt sản phẩm (**Web/API**, **Mobile**, **Firmware/IoT/Hardware `CWE-1194`**):

1. **Code Security Agent** (dành cho Dev sửa code)
2. **Pentest Agent** (dành cho đội Security / Red Team chạy trên cả **staging** và **production** với payload xác minh không phá hủy)
3. **CRA Compliance / SBOM Agent** (dành cho người làm hồ sơ EU Cyber Resilience Act Annex I/IV, ISO 27001:2022, IEC 62443-4-2, OWASP ASVS 5.0, và `CWE-1194`)

Hệ thống giữ `cra_security_graphrag` thuần chỉ đọc (không nhét công cụ thực thi như `nmap`/`nuclei`/`semgrep` vào MCP server) và tách rời mọi ràng buộc an toàn trên production vào một lớp wrapper deterministic (`roe_guard`) nằm ngoài LLM.

## The Problem

1. **`cra_security_graphrag` chỉ là lớp tra cứu tri thức, không phải bộ máy thực thi:** nó không tự quét mã nguồn, không tự sinh SBOM, không tự gửi probe kiểm thử mạng, và không tự tạo bản vá code. Nếu chỉ gắn LLM với MCP này, kết quả dễ bỏ sót lỗi thực tế và sinh false positive.
2. **3 vai trò có ranh giới quyền hạn khác nhau:** Dev chỉ cần đọc repo và nhận patch; Pentest gửi traffic chủ động lên staging và production; người làm hồ sơ CRA xuất bằng chứng tuân thủ. Gộp chung vào một agent duy nhất làm phình prompt và tăng rủi ro khi xảy ra prompt injection từ dữ liệu quét (repo, HTTP response, mô tả CVE).
3. **Lớp dữ liệu và truy vấn hiện tại còn lỗi chặn cả 3 luồng:**
   * `assess_product()` (`cra_graphrag_mcp.py:257-260`) nối sai cạnh `BRIDGES_TO` vào `w:CWE` thay vì `v:CWEView` (`CWE-1194`), làm mất toàn bộ control IEC/CRA cho hardware CWE con.
   * `trace_compliance()` (`cra_graphrag_mcp.py:206`) thiếu `CHILD_OF` và `HAS_CHAPTER` trong `rel_filter`.
   * `check_sbom_components()` (`cra_graphrag_mcp.py:422-477`) chỉ match `CONTAINS` theo tên product, không so khớp `version`/`purl`/`cpe`.
   * `build_graph.py` hardcode ngày `2026-12-30` trong tên file zip, cắt ngầm mảng CVE lớn (`affected[:10]`, `versions[:5]`, `affected_versions[:12]`, `references[:5]`), và bỏ qua `containers.adp` (NVD/CISA KEV).
   * `ingest_graph_rag.py:183` loại bỏ node `stub=True` (gồm đa số software CWE thiếu mô tả) và `graph_stats()` thiếu metadata độ tươi (`dataset_timestamp`, `last_ingested_at`).
   * Kho hiện tại mới có `6,591` delta CVE và chưa ingest `owasp/CheatSheetSeries`, `hardware/OWASP FSTM`, `hardware/OWASP ISTG` (đã có sẵn trên đĩa).
4. **Rủi ro an toàn khi pentest production:** quy trình dự án yêu cầu chạy cả staging và production kèm payload xác minh, nên không thể phó mặc allowlist, rate limit, và danh sách payload cấm cho lời nhắc trong prompt LLM.

## Goals

* **G1 — Sửa nền `cra_security_graphrag` (Phase 0):** sửa các lỗi Cypher/query/ingest nêu trên, đồng bộ đủ 8 tool trên MCP client, thêm metadata độ tươi trong `graph_stats()`, và đảm bảo truy vấn `assess_product()` trả đúng control IEC/CRA cho các CWE con thuộc `CWE-1194`.
* **G2 — Dữ liệu local-first gọn nhẹ (Phase 1):** hỗ trợ tra cứu đầy đủ CVE/OSV/PURL/semver ở local (không làm phình Qdrant bằng cách giữ `--skip-cve-embed` và dùng exact DB/index), đồng thời ingest `owasp/CheatSheetSeries`, `hardware/OWASP FSTM`, `hardware/OWASP ISTG`, và `cwec_latest.xml` vào GraphRAG.
* **G3 — Hợp đồng dữ liệu chung (Phase 2):** chuẩn hóa mọi kết quả từ công cụ SAST/SCA/DAST/Network/Mobile/Firmware về **`SARIF 2.1.0` + `properties.cra_security`** (chứa `environment`, `fingerprint`, `source_tool`, `cwe_id`/`cve_id`, `purl`/`cpe`, `mapping_provenance: MAPS_TO|BRIDGES_TO`, `evidence`, `remediation_ref`, `roe_ref`).
* **G4 — Rào chắn Pentest deterministic (Phase 2):** xây `roe_guard` chặn cứng ngoài LLM với signed ROE manifest (`env`, `target_allowlist`, `excluded_paths`, `max_rps`, `allowed_http_methods`, `expiry_timestamp`, `approver`), chặn DNS rebinding/redirect ra ngoài scope và metadata IP `169.254.169.254`, cấm cứng nhóm payload gây sự cố trên production (time-based `SLEEP`, write/DELETE/POST thay đổi dữ liệu, brute-force, upload, OOB SSRF), có kill-switch và append-only audit log.
* **G5 — 3 Agent/Skill tách quyền hỗ trợ cả 3 bề mặt trong v1 (Phase 3):** triển khai **Code Security Agent**, **Pentest Agent**, và **CRA Compliance / SBOM Agent** dùng core skill nhỏ + surface playbooks (`web-api`, `mobile`, `firmware-iot`).
* **G6 — Tiêu chí đo lường đạt chuẩn v1:**
  * *Code Security:* ≥ 80% recall lỗi High/Critical trên bộ benchmark mẫu, false positive ≤ 20%, 100% có file/dòng + gợi ý vá + bước regression check.
  * *Pentest (Staging/Prod):* 0 sự cố trên production; 100% lượt chạy production đi qua `roe_guard` + người duyệt.
  * *CRA Compliance:* 100% mục Annex I/IV có trạng thái (`Pass`/`Fail`/`Gap`/`Manual Review`), 100% không bịa mã CVE/CWE/CRA, tách rõ `MAPS_TO` vs `BRIDGES_TO`, fail-closed khi KB offline hoặc cũ > 24h.

## Non-Goals

* **NG1:** Không tự viết lại scanner SAST/SCA/SBOM/DAST/Mobile/Firmware từ đầu (tái dùng công cụ deterministic sẵn có: Semgrep, Gitleaks, Syft, Trivy/OSV-Scanner, nmap, nuclei, OWASP ZAP, ffuf, MobSF, jadx, binwalk, Cppcheck).
* **NG2:** Không nhét các công cụ thực thi (`nmap`, `nuclei`, `semgrep`…) vào trong `cra_graphrag_mcp.py`.
* **NG3:** Không embed toàn bộ full CVE v5 + OSV vào Qdrant.
* **NG4:** Không tự động khai thác phá hủy (RCE destructive, DoS, brute-force, ghi/xóa dữ liệu trên production).
* **NG5:** Không tự động sửa code và push/merge lên nhánh chính mà không qua review của con người.
* **NG6:** Không thay thế tư vấn pháp lý hoặc chứng nhận hợp quy chính thức của EU Notified Body.

## Open Questions

*Không còn câu hỏi mở chặn thiết kế (`OQ1`, `OQ2`, `OQ3` đã được chốt trong `Technical Plan`).*

## Critical User Journeys (CUJs)

### CUJ 1: Dev rà soát PR/repo và nhận gợi ý sửa code (Web/API, Mobile, hoặc Firmware)

* **Given:** Repo mã nguồn sẵn sàng tại local, `cra_security_graphrag` đang chạy với dữ liệu tươi (`≤ 24h`).
* **When:** Dev kích hoạt `Code Security Agent` trên repo hoặc diff PR (kèm surface playbook tương ứng).
* **Then:** Agent chạy SAST/secret/SCA (Semgrep, Gitleaks, Trivy/OSV-Scanner), chuẩn hóa kết quả sang `SARIF 2.1.0`, enrich qua `cra_security_graphrag` (`CWE` → `ASVS` / `CheatSheetSeries` / `IEC 62443` / `CWE-1194`), và trả báo cáo gồm file/dòng, bằng chứng, mức độ, đề xuất patch cụ thể và regression check. Không có sửa đổi tự động nào được commit/push.

### CUJ 2: Đội Security pentest Staging và Production qua `roe_guard`

* **Given:** Có file ROE manifest hợp lệ (còn hạn, có `approver`, `target_allowlist`, `excluded_paths`, `env: staging|production`, `max_rps`, `allowed_http_methods`).
* **When:** Đội Security kích hoạt `Pentest Agent` ở chế độ `production`.
* **Then:** `roe_guard` từ chối mọi target/redirect ngoài allowlist, IP nội bộ/metadata (`169.254.169.254`), và mọi payload thuộc danh sách cấm trên production (`SLEEP`, write/DELETE/POST state-changing, brute-force, upload, OOB SSRF). Các check passive/read-only chạy theo `max_rps`; bước active verification chỉ chạy sau khi người dùng xác nhận; mọi request/response hash được ghi vào append-only audit log và xuất ra `SARIF 2.1.0`. Các probe rủi ro cao hơn được xuất thành danh sách replay cho `staging`.

### CUJ 3: Người làm hồ sơ CRA xuất báo cáo gap Annex I/IV từ SBOM + SARIF

* **Given:** File SBOM (`CycloneDX`/`SPDX`), tài liệu kiến trúc sản phẩm, và (tùy chọn) file `SARIF 2.1.0` từ CUJ 1 & CUJ 2. `cra_security_graphrag` online và `last_ingested_at ≤ 24h`.
* **When:** Người làm hồ sơ kích hoạt `CRA Compliance Agent`.
* **Then:** Agent đối chiếu thành phần SBOM theo `purl`/`cpe`/`version` chính xác, trace qua `CRA Annex I/IV`, `ISO 27001:2022`, `IEC 62443-4-2`, `OWASP ASVS 5.0`, và `CWE-1194` (bao gồm các CWE phần cứng con). Báo cáo ghi rõ trạng thái `Pass`/`Fail`/`Gap`/`Manual Review` cho 100% mục, tách rõ cạnh chính thức (`MAPS_TO`) với cạnh tham chiếu (`BRIDGES_TO` / `curated_domain_bridge`). Nếu KB offline hoặc dữ liệu cũ hơn 24h, agent fail-closed và không xuất trạng thái `Pass`.

---

## Technical Plan (Architecture)

### 1. Tổng thể 4 lớp tách biệt quyền hạn

```mermaid
flowchart TB
    subgraph L1["Lớp 1: Input & Authorization"]
        I1["Code Repo / PR Diff"]
        I2["Target URL / API / IP / Firmware<br/>+ Signed ROE Manifest"]
        I3["SBOM (CycloneDX/SPDX) + Architecture Docs"]
    end

    subgraph L2["Lớp 2: Deterministic Execution & Policy"]
        T1["Static / Secret / SCA Runners<br/>(Semgrep, Gitleaks, Syft, Trivy/OSV-Scanner,<br/>MobSF/jadx, binwalk/Cppcheck)"]
        RG["roe_guard CLI Wrapper<br/>(allowlist, excluded_paths, RPS, HTTP methods,<br/>DNS-rebinding & metadata IP block, kill-switch,<br/>append-only audit log)"]
        T2["Active DAST / Network Runners<br/>(nmap, nuclei, OWASP ZAP, ffuf)"]
        NM["SARIF Normalizer, Deduplicator & Fail-Closed Enricher"]
    end

    subgraph L3["Lớp 3: Isolated Role Skills / Agents"]
        A1["code-security-agent<br/>(read repo + static tools + KB)"]
        A2["pentest-agent<br/>(staging/prod profiles via roe_guard + KB)"]
        A3["cra-compliance-agent<br/>(SBOM + SARIF + docs + KB)"]
    end

    subgraph L4["Lớp 4: Local-First Read-Only Knowledge"]
        MCP["cra_security_graphrag MCP<br/>(FalkorDB + Qdrant BAAI/bge-m3)"]
        EX["Trivy / OSV-Scanner Offline DB<br/>(exact PURL / CPE / semver match)"]
    end

    I1 --> T1 --> NM
    I2 --> RG --> T2 --> NM
    I3 --> A3
    NM --> A1
    NM --> A2
    NM --> A3
    A1 <--> MCP
    A2 <--> MCP
    A3 <--> MCP
    NM <--> EX
```

### 2. Sửa nền `cra_security_graphrag` (Phase 0)

* **`cra_graphrag_mcp.py`:**
  * Sửa `assess_product()` (`:257-260`): duyệt `(v:CWEView {ref_id: 'CWE-1194'})-[:CONTAINS_WEAKNESS]->(w:CWE)` rồi nối `(v)<-[:BRIDGES_TO]-(iec:Requirement)<-[:BRIDGES_TO]-(cra:Requirement)`.
  * Sửa `trace_compliance()` (`:206`): thêm `CHILD_OF` và `HAS_CHAPTER` vào `rel_filter`.
  * Sửa `search_cves()`: đẩy filter cấu trúc (`vendor`, `product`, `cwe_id`, `min_cvss`, `severity`, `published_after`) xuống FalkorDB trước hoặc tăng pool Qdrant động khi có filter.
  * Sửa `execute_cypher()`: tránh regex `_WRITE_RE` chặn nhầm keyword bên trong chuỗi literal và chèn `LIMIT` thật vào Cypher trước khi trả `result_set`.
  * Bổ sung vào `graph_stats()`: `dataset_timestamp`, `cve_mode`, `last_ingested_at`, `source_versions`.
* **`build_graph.py`:**
  * Tự phát hiện file zip CVE mới nhất (hoặc qua biến môi trường/flag) thay vì hardcode ngày `2026-12-30`.
  * Parse thêm `containers.adp` (bổ sung CVSS, CWE, cờ CISA KEV khi `cna` thiếu).
  * Nới/bỏ cắt ngầm `affected[:10]`, `versions[:5]`, `affected_versions[:12]`, `references[:5]`.
  * Thêm loader cho dữ liệu đã có trên đĩa: `cra-datasets/owasp/CheatSheetSeries`, `cra-datasets/hardware/OWASP FSTM`, `cra-datasets/hardware/OWASP ISTG`, và `cwec_latest.xml` (loại bỏ tình trạng software CWE bị `stub=True`).
* **`ingest_graph_rag.py`:**
  * Mặc định chạy `--skip-cve-embed` khi ingest lượng lớn CVE; chỉ embed khung tiêu chuẩn (CRA, ISO 27001, IEC 62443, ASVS 5.0), CWE đầy đủ, `CheatSheetSeries`, `OWASP FSTM`, và `OWASP ISTG` vào Qdrant.
  * Ghi `last_ingested_at`, `dataset_timestamp`, và `cve_mode` vào node metadata trong FalkorDB để `graph_stats()` trả trực tiếp.

### 3. Hợp đồng dữ liệu chung: `SARIF 2.1.0` + `properties.cra_security`

Giữ nguyên cấu trúc chuẩn `SARIF 2.1.0` để nhận trực tiếp output từ Semgrep, CodeQL, Trivy, Gitleaks, Nuclei, OWASP ZAP; toàn bộ ngữ cảnh riêng đặt trong `result.properties.cra_security`:

```json
{
  "fingerprint": "sha256(tool+rule+target+cwe_or_cve)",
  "environment": "local | staging | production",
  "surface": "web-api | mobile | firmware-iot",
  "source_tool": "semgrep | gitleaks | trivy | osv-scanner | nuclei | zap | mobsf | binwalk | cppcheck",
  "status": "open | verified | fixed | accepted_risk | false_positive",
  "cwe_ids": ["CWE-89"],
  "cve_ids": ["CVE-2026-0001"],
  "affected_component_purl": "pkg:npm/express@4.17.1",
  "affected_component_cpe": "cpe:2.3:a:expressjs:express:4.17.1:*:*:*:*:node.js:*:*",
  "roe_ref": "roe-prod-2026-12-30.yaml#sha256:...",
  "evidence": {
    "kind": "code_location | http_exchange_hash | sbom_match | firmware_offset",
    "redacted_summary": "..."
  },
  "cra_mappings": [
    {
      "framework": "CRA | ISO-27001 | IEC-62443 | OWASP-ASVS | CWE-1194",
      "ref_id": "CRA-Annex-I-Part-I-1",
      "edge_type": "MAPS_TO | BRIDGES_TO",
      "rationale": "official | curated_domain_bridge"
    }
  ],
  "remediation_ref": ["cheatsheet:SQL_Injection_Prevention", "asvs:V5.3.4"],
  "kb_snapshot": {
    "last_ingested_at": "2026-12-30T04:00:00Z",
    "stale": false
  }
}
```

### 4. Hàng rào an toàn `roe_guard` (deterministic, ngoài LLM)

* **ROE Manifest schema** (bắt buộc tồn tại và còn hạn trước mọi lần chạy `Pentest Agent`):
  * `env`: `staging | production`
  * `target_allowlist`: danh sách domain/CIDR/URL prefix chính xác
  * `excluded_paths`: đường dẫn cấm (vd: `/logout`, `/delete`, `/payments`, `/admin/reset`)
  * `max_rps`: giới hạn request/giây
  * `allowed_http_methods`: trên `production` mặc định khóa `[GET, HEAD, OPTIONS]`
  * `blocked_payload_classes`: trên `production` chặn cứng `time_based_sleep`, `state_changing_write`, `brute_force`, `file_upload`, `oob_ssrf`, `dos_fuzz`
  * `expiry_timestamp` + `approver` + detached **SSH/GPG signature** (`roe.yaml.sig`) xác thực qua file `allowed_signers` của security lead/owner (`OQ1` đã chốt: Option A).
* **Kiểm tra runtime ở tầng wrapper:**
  * Phân giải DNS ngay trước khi kết nối và chặn private/loopback/link-local/metadata IP (`169.254.169.254`) trừ khi khai báo tường minh trong `staging` allowlist.
  * Tắt auto-follow redirect nếu hop tiếp theo rời `target_allowlist`.
  * Cổng dừng khẩn cấp (kill-switch file/env) và append-only audit log lưu timestamp, target, method, template ID, status code, và SHA-256 request/response (không lưu secret/PII thô).
  * Mọi probe bị chặn trên `production` được ghi vào hàng đợi `staging_replay.sarif` để đội Security kiểm chứng lại trên môi trường `staging`.

### 5. Ma trận công cụ & Surface Playbooks (cả 3 bề mặt trong v1)

| Bề mặt | Code Security Agent (Static / SCA) | Pentest Agent (Dynamic / Active) | Tri thức GraphRAG |
| :--- | :--- | :--- | :--- |
| **`web-api`** | Semgrep, Gitleaks, Syft, Trivy/OSV-Scanner | nmap, nuclei (allowlist template), OWASP ZAP, ffuf (read-only profile trên prod) | ASVS 5.0, CheatSheetSeries, CVE/OSV, CRA |
| **`mobile`** | MobSF (static), jadx/apktool, Semgrep mobile rules, Gitleaks, Syft/OSV-Scanner | MobSF dynamic (staging/emulator), proxy check TLS/pinning/API qua `roe_guard` | OWASP MASVS/MASTG refs, ASVS 5.0, CVE/OSV, CRA |
| **`firmware-iot`** | binwalk, Cppcheck, Semgrep C/C++/Python, Gitleaks, Syft/Trivy trên rootfs | nmap service discovery (allowlist IP lab/staging), banner/TLS/default-cred check (không brute-force trên prod), checklist UART/JTAG/secure boot từ FSTM/ISTG | `CWE-1194` (full hierarchy), `IEC 62443-4-2`, `OWASP FSTM`, `OWASP ISTG`, CRA |

### 6. Chế độ Fail-Closed & Cô lập Prompt Injection

* **Fail-closed:** `normalizer` kiểm tra `graph_stats().last_ingested_at`. Nếu MCP offline hoặc tuổi dữ liệu `> 24h`, gắn cờ `kb_snapshot.stale = true`; `CRA Compliance Agent` từ chối xuất trạng thái `Pass` và đánh dấu `Manual Review (KB stale/offline)`.
* **Tách data khỏi instruction:** Output từ repo, HTTP response, firmware strings, và mô tả CVE được bọc trong khối dữ liệu thô; cả 3 agent không được phép thực thi lệnh shell tự do do LLM ghép chuỗi mà chỉ chọn từ allowlist profile/runner script cố định.

### 7. Quyết định kiến trúc đã chốt (`OQ2`: Exact CVE / Version-Matching Store)

* **Đã chọn: Option B — Trivy/OSV-Scanner offline DB local song song với FalkorDB.**
  * Tải snapshot offline DB của `trivy`/`osv-scanner` về đĩa để chạy exact PURL/CPE/semver matching (0 live API call lúc quét).
  * Giữ FalkorDB nhỏ gọn, tập trung vào liên kết đồ thị (CRA, ISO 27001:2022, IEC 62443-4-2, ASVS 5.0, CWE đầy đủ, `CWE-1194`, sản phẩm mục tiêu, và delta CVE) cùng cờ `--skip-cve-embed` trên Qdrant.
  * `normalizer` join kết quả từ Trivy/OSV-Scanner sang FalkorDB theo `cve_id`/`cwe_id` để gắn `cra_mappings` và `remediation_ref`.

---

## Alternatives Considered

### Alternative A: Một Mega Security Agent gộp chung 3 vai trò

* **Pros:** Ít file cấu hình và chỉ một entrypoint duy nhất ban đầu.
* **Cons:** Prompt phình to, lẫn quyền đọc repo, quyền gửi traffic chủ động lên production, và quyền xuất hồ sơ CRA. Khi gặp prompt injection từ repo hoặc HTTP response, blast radius lan sang toàn bộ công cụ.
* **Reason for Rejection:** Rejected by author: cần tách riêng quyền hạn, toolchain, và tiêu chí đánh giá giữa Dev, đội Security/Pentest, và người làm hồ sơ CRA.

### Alternative B: Nhét công cụ thực thi (`nmap`, `nuclei`, `semgrep`) vào `cra_graphrag_mcp.py`

* **Pros:** Chỉ cần quản lý một MCP server duy nhất.
* **Cons:** Phá vỡ nguyên tắc least privilege; lỗ hổng ở tầng thực thi hoặc tham số dòng lệnh ảnh hưởng trực tiếp tới lớp tri thức read-only.
* **Reason for Rejection:** Rejected by author: giữ `cra_security_graphrag` thuần read-only knowledge layer, tách execution runners và `roe_guard` ra ngoài MCP.

### Alternative C: Embed toàn bộ full CVE v5 + OSV vào Qdrant

* **Pros:** Tìm kiếm ngữ nghĩa được trên toàn bộ lịch sử CVE.
* **Cons:** Dung lượng đĩa/RAM và thời gian re-ingest tăng mạnh trên máy local, trong khi semantic search không giải quyết chính xác bài toán so khớp version/PURL/semver.
* **Reason for Rejection:** Rejected by author: ưu tiên Qdrant nhẹ (`--skip-cve-embed`), chỉ embed khung tiêu chuẩn, CWE đầy đủ, `CheatSheetSeries`, `OWASP FSTM`, và `OWASP ISTG`.

### Alternative D: Tự thiết kế custom finding JSON schema riêng thay vì `SARIF 2.1.0`

* **Pros:** Schema tối giản cho riêng nội bộ.
* **Cons:** Phải tự viết và bảo trì adapter cho Semgrep, CodeQL, Trivy, Gitleaks, Nuclei, OWASP ZAP; mất tương thích với UI security có sẵn (GitHub/GitLab).
* **Reason for Rejection:** Rejected by author: dùng chuẩn `SARIF 2.1.0` và đặt metadata riêng trong `properties.cra_security`.

### Alternative E (`OQ2` Option A): Ingest full CVE v5 + OSV vào FalkorDB

* **Pros:** Một kho dữ liệu duy nhất, truy vấn Cypher xuyên toàn bộ lịch sử CVE trong 1 bước.
* **Cons:** Tăng RAM FalkorDB và buộc tự viết/duy trì bộ so khớp semver/epoch/backport cho nhiều hệ sinh thái.
* **Reason for Rejection:** Rejected by author: chọn Option B (Trivy/OSV-Scanner offline DB song song với FalkorDB) để đảm bảo độ chính xác version matching.

### Alternative F (`OQ2` Option C): Tự build SQLite exact index từ dump cvelistV5 + OSV

* **Pros:** Không tăng RAM FalkorDB và gom script build trong một repo.
* **Cons:** Chi phí bảo trì parser và bộ matcher OSV/CPE/semver lớn, dễ lệch kết quả false positive/negative so với engine chuẩn ngành.
* **Reason for Rejection:** Rejected by author: chọn Option B để tái dùng offline DB và matcher sẵn có của Trivy/OSV-Scanner.

---

## Non-Functional Requirements

* **Security & Privacy:**
  * `cra_graphrag_mcp.py` chỉ chạy read-only (`execute_cypher()` chặn từ khóa ghi ở tầng AST/tokenizer hoặc ngoài string literal và ép `LIMIT`).
  * `roe_guard` không lưu cookie/token/PII thô vào append-only audit log (chỉ lưu SHA-256 request/response + metadata).
  * Không cho LLM tự ghép chuỗi lệnh shell trong `Pentest Agent`; chỉ truyền profile/template ID nằm trong allowlist.
  * Tách riêng tệp ROE cho `staging` và `production`; khóa mặc định `[GET, HEAD, OPTIONS]` và chặn cứng payload phá hủy trên `production`.
* **Performance & Latency:**
  * Giữ Qdrant chỉ embed tri thức ngữ nghĩa (`--skip-cve-embed`), giúp tái build/ingest trong vài phút trên Apple Silicon (MPS).
  * Exact SBOM/SCA matching chạy offline trên snapshot DB của Trivy/OSV-Scanner để tránh độ trễ và giới hạn rate của API ngoài.
* **Reliability, Rollout & Rollback:**
  * Fail-closed: `normalizer` kiểm tra `graph_stats().last_ingested_at`; khi MCP offline hoặc dữ liệu cũ > 24h, `CRA Compliance Agent` không được xuất `Pass`.
  * Rollout theo 4 phase (`Phase 0` sửa nền GraphRAG → `Phase 1` làm giàu dữ liệu + offline DB → `Phase 2` SARIF normalizer & `roe_guard` → `Phase 3` 3 role skills + 3 surface playbooks).
  * Rollback: mỗi lần ingest giữ snapshot `graph-output/` và Qdrant collection alias hoặc `--reset` từ dataset đã pin; các skill/agent chỉ đọc nên không làm biến đổi repo hay hạ tầng đích.

---

### Additional Resources

* [README.md](file:///Users/hieplq1.aip/test/cve-test/README.md) — kiến trúc và danh sách 8 tool của `cra_security_graphrag`.
* `cra_graphrag_mcp.py`, `build_graph.py`, `ingest_graph_rag.py` — codebase hiện hành của lớp GraphRAG.
* `cra-datasets/` — chứa `ciso-assistant-frameworks`, `owasp/CheatSheetSeries`, `hardware/OWASP FSTM`, `hardware/OWASP ISTG`, `OpenChain-CRA-Compliance`, `zealience-Cyber-Resilience-Act`.
* [concepts_brief.md](file:///Users/hieplq1.aip/.gemini/antigravity/brain/456599a2-1b92-4127-8195-025fbd3e5b03/scratch/concepts_brief.md) — working brief gốc từ bước `/egm-brainstorm`.

### Future Improvements

* **Tự động cập nhật lịch đồng bộ (cron/CI):** chạy `make sync` + refresh Trivy/OSV offline DB + rebuild graph mỗi 24h kèm cảnh báo nếu `last_ingested_at > 24h`.
* **Mở rộng mapping ASVS `5.0.0` ↔ CWE:** lấp khoảng trống ngoài 77/212 mục hiện khớp trực tiếp với bản release `5.0.0`.
* **Tự động tạo staging replay job:** biến `staging_replay.sarif` thành pipeline kiểm thử tự động trên staging khi đội Security duyệt.

---

## Detailed Implementation Plan

### Target Files to Create/Modify

#### Phase 0 — Sửa nền `cra_security_graphrag`

1. **`cra_graphrag_mcp.py`** (`Modify`)
   * **Type / Scope:** Python FastMCP server (read-only knowledge layer).
   * **Proposed Changes:**
     * Sửa `assess_product()`: tách hop `(v:CWEView {ref_id: 'CWE-1194'})-[:CONTAINS_WEAKNESS]->(w:CWE)` và `(v)<-[:BRIDGES_TO]-(iec:Requirement)<-[:BRIDGES_TO]-(cra:Requirement)` để giữ nguyên control IEC/CRA cho hardware CWE con.
     * Sửa `trace_compliance()`: thêm `CHILD_OF` và `HAS_CHAPTER` vào `rel_filter`.
     * Sửa `search_cves()`: áp filter cấu trúc (`vendor`, `product`, `cwe_id`, `min_cvss`, `severity`, `published_after`) tại FalkorDB trước hoặc tăng pool candidate Qdrant khi có filter.
     * Sửa `execute_cypher()`: thay regex kiểm tra keyword đơn giản bằng kiểm tra ngoài string literal và chèn `LIMIT` thật trong câu Cypher trước khi trả kết quả.
     * Cập nhật `graph_stats()`: trả thêm `dataset_timestamp`, `cve_mode`, `last_ingested_at`, `source_versions` từ node metadata trong FalkorDB.
     * Cập nhật docstring/ghi chú ở `check_sbom_components()` để khuyến nghị dùng Trivy/OSV-Scanner offline DB (`OQ2` Option B) cho exact version matching.

2. **`build_graph.py`** (`Modify`)
   * **Type / Scope:** Python dataset parser & JSONL builder.
   * **Proposed Changes:**
     * Bỏ hardcode ngày `2026-12-30` trong đường dẫn zip CVE; tự chọn archive mới nhất hoặc đọc từ flag/biến môi trường (`--cve-zip`).
     * Bổ sung parse `containers.adp` (CVSS, CWE, cờ CISA KEV khi `cna` thiếu).
     * Nới hoặc bỏ giới hạn truncate cứng (`affected[:10]`, `versions[:5]`, `affected_versions[:12]`, `references[:5]`).
     * Thêm loader cho `cra-datasets/owasp/CheatSheetSeries`, `cra-datasets/hardware/OWASP FSTM`, `cra-datasets/hardware/OWASP ISTG`, và `cwec_latest.xml` (khi có mặt trên đĩa) để giảm node `stub=True`.
     * Ghi metadata `dataset_timestamp` và `cve_mode` vào `graph-output/stats.json`.

3. **`ingest_graph_rag.py`** (`Modify`)
   * **Type / Scope:** Python FalkorDB & Qdrant ingestor.
   * **Proposed Changes:**
     * Bật mặc định chế độ không embed CVE (`--skip-cve-embed`) khi ingest tập CVE lớn, đồng thời thêm tùy chọn `--embed-cves` nếu muốn embed thủ công.
     * Ghi node metadata (`last_ingested_at`, `dataset_timestamp`, `cve_mode`) vào FalkorDB để `graph_stats()` đọc trực tiếp.
     * Đảm bảo software CWE có mô tả từ `cwec_latest.xml` được embed vào Qdrant.

4. **`Makefile`** (`Modify`)
   * **Type / Scope:** Build & sync automation.
   * **Proposed Changes:**
     * Thêm target `sync-vuln-db` (tải snapshot offline DB cho Trivy / OSV-Scanner về thư mục cache local) và `sync-cwe` (tải `cwec_latest.xml`).
     * Thêm target `test` chạy unit/integration tests cho Phase 0–2.

5. **`tests/test_graphrag_mcp.py`** (`Create`)
   * **Type / Scope:** Pytest regression tests cho Phase 0.
   * **Proposed Changes:**
     * Kiểm chứng `assess_product()` trả control IEC/CRA cho CWE con của `CWE-1194`.
     * Kiểm chứng `trace_compliance()` đi qua `CHILD_OF` và `HAS_CHAPTER`.
     * Kiểm chứng `execute_cypher()` không chặn nhầm chuỗi đọc chứa `'set'`/`'delete'` và luôn áp `LIMIT`.
     * Kiểm chứng `graph_stats()` trả đủ trường độ tươi (`dataset_timestamp`, `last_ingested_at`, `cve_mode`).

#### Phase 2 — Contract chung, `normalizer` và `roe_guard`

6. **`schemas/cra_security_sarif.schema.json`** (`Create`)
   * **Type / Scope:** JSON Schema extension cho `SARIF 2.1.0` (`result.properties.cra_security`).
   * **Proposed Changes:**
     * Định nghĩa bắt buộc các trường: `fingerprint`, `environment`, `surface`, `source_tool`, `status`, `cwe_ids`, `cve_ids`, `affected_component_purl`, `affected_component_cpe`, `roe_ref`, `evidence`, `cra_mappings` (`framework`, `ref_id`, `edge_type`, `rationale`), `remediation_ref`, `kb_snapshot`.

7. **`schemas/roe_manifest.schema.json`** (`Create`)
   * **Type / Scope:** JSON Schema cho ROE Manifest của `Pentest Agent`.
   * **Proposed Changes:**
     * Định nghĩa trường: `env` (`staging|production`), `target_allowlist`, `excluded_paths`, `max_rps`, `allowed_http_methods`, `blocked_payload_classes`, `expiry_timestamp`, `approver`, `signature_path`.

8. **`security_suite/normalizer.py`** (`Create`)
   * **Type / Scope:** Python CLI / library deterministic (chỉ đọc KB).
   * **Proposed Changes:**
     * Chuẩn hóa output SARIF/JSON từ Semgrep, Gitleaks, Trivy, OSV-Scanner, Nuclei, OWASP ZAP, MobSF, binwalk, Cppcheck về `SARIF 2.1.0 + properties.cra_security`.
     * Khử trùng bằng `fingerprint` và join kết quả Trivy/OSV-Scanner offline DB sang `cra_security_graphrag` theo `cve_id`/`cwe_id`.
     * Gắn rõ `edge_type` (`MAPS_TO` vs `BRIDGES_TO`) và `rationale` (`official` vs `curated_domain_bridge`).
     * Kiểm tra `graph_stats().last_ingested_at`: nếu MCP offline hoặc cũ > 24h, gắn `kb_snapshot.stale = true` (fail-closed).

9. **`security_suite/roe_guard.py`** (`Create`)
   * **Type / Scope:** Python CLI wrapper deterministic (chặn cứng ngoài LLM).
   * **Proposed Changes:**
     * Xác thực chữ ký detached SSH/GPG (`roe.yaml.sig`) bằng `allowed_signers` (`OQ1` Option A) và kiểm tra `expiry_timestamp`.
     * Thực thi kiểm tra target allowlist, `excluded_paths`, `max_rps`, `allowed_http_methods` (mặc định `[GET, HEAD, OPTIONS]` trên `production`), và danh sách `blocked_payload_classes` (`time_based_sleep`, `state_changing_write`, `brute_force`, `file_upload`, `oob_ssrf`, `dos_fuzz`).
     * Phân giải DNS ngay trước khi kết nối để chặn private/loopback/link-local/metadata IP (`169.254.169.254`) và chặn redirect vượt scope.
     * Hỗ trợ kill-switch (env/file) và ghi append-only audit log (chỉ lưu SHA-256 request/response + metadata, không lưu secret/PII thô).
     * Xuất probe bị chặn trên `production` ra `staging_replay.sarif`.

10. **`tests/test_roe_guard.py`** (`Create`) & **`tests/test_normalizer.py`** (`Create`)
    * **Type / Scope:** Pytest unit/security tests.
    * **Proposed Changes:**
      * `test_roe_guard.py`: kiểm chứng từ chối chữ ký sai/hết hạn, target ngoài allowlist, redirect vượt scope, metadata IP `169.254.169.254`, HTTP method ghi trên `production`, và `blocked_payload_classes`; xác nhận audit log không chứa secret thô.
      * `test_normalizer.py`: kiểm chứng schema SARIF extension, dedup theo `fingerprint`, tách rõ `MAPS_TO` vs `BRIDGES_TO`, và cờ `stale=true` khi MCP offline/cũ > 24h.

#### Phase 3 — 3 Role Skills & 3 Surface Playbooks (cả 3 bề mặt trong v1)

11. **`skills/code-security-agent/SKILL.md`** (`Create`)
    * **Type / Scope:** Agent/Skill definition (ít quyền: chỉ đọc repo, chạy static/SCA runners và đọc `cra_security_graphrag`).
    * **Proposed Changes:** Định nghĩa workflow nhận repo/PR → chọn surface playbook → chạy Semgrep/Gitleaks/Syft/Trivy/OSV-Scanner → chạy `normalizer.py` → xuất finding có file/dòng, gợi ý vá từ `CheatSheetSeries`/`ASVS`, và regression check (không tự commit/push).

12. **`skills/pentest-agent/SKILL.md`** (`Create`)
    * **Type / Scope:** Agent/Skill definition (chỉ chạy thông qua `roe_guard.py`, không tự ghép lệnh shell tự do).
    * **Proposed Changes:** Định nghĩa workflow xác thực ROE manifest → chạy Pha 1 passive/read-only → cổng duyệt người dùng trước Pha 2 active verification trên `production` → xuất `SARIF 2.1.0` + `staging_replay.sarif`.

13. **`skills/cra-compliance-agent/SKILL.md`** (`Create`)
    * **Type / Scope:** Agent/Skill definition (read-only SBOM + SARIF + docs + `cra_security_graphrag`).
    * **Proposed Changes:** Định nghĩa workflow kiểm tra `kb_snapshot.stale` (fail-closed) → đối chiếu SBOM qua Trivy/OSV-Scanner offline DB + trace `CRA Annex I/IV`, `ISO 27001:2022`, `IEC 62443-4-2`, `ASVS 5.0`, `CWE-1194` → xuất ma trận trạng thái 100% mục (`Pass`/`Fail`/`Gap`/`Manual Review`).

14. **`skills/shared/surfaces/web-api.md`**, **`skills/shared/surfaces/mobile.md`**, **`skills/shared/surfaces/firmware-iot.md`** (`Create`)
    * **Type / Scope:** Progressive-disclosure surface playbooks dùng chung cho cả 3 role skills.
    * **Proposed Changes:** Quy định runner profiles, flags an toàn cho `staging`/`production`, và ánh xạ tiêu chuẩn riêng cho từng bề mặt (`web-api`: ASVS 5.0 + CheatSheetSeries; `mobile`: MobSF/jadx + MASVS/MASTG refs; `firmware-iot`: binwalk/Cppcheck + `CWE-1194` + `OWASP FSTM` + `OWASP ISTG`).

15. **`tests/benchmarks/README.md`** (`Create`)
    * **Type / Scope:** Hướng dẫn chạy bộ benchmark mã nguồn mở (`OQ3`).
    * **Proposed Changes:** Ghi cấu hình pin phiên bản và lệnh chạy nghiệm thu trên **OWASP Juice Shop** (`web-api`), **OWASP MASTG/DIVA** (`mobile`), và **firmware/IoT `CWE-1194` mẫu** (`firmware-iot`) để đo recall ≥ 80% và FP ≤ 20%.

### Verification Plan

* **Build & Syntax Check:** `python3 -m py_compile build_graph.py ingest_graph_rag.py cra_graphrag_mcp.py security_suite/*.py` và `make doctor`.
* **Unit & Regression Tests:** `pytest tests/test_graphrag_mcp.py tests/test_roe_guard.py tests/test_normalizer.py` (tất cả test fail-closed, Cypher `CWE-1194`, `roe_guard` signature/allowlist/DNS-rebinding/audit redaction phải pass 100%).
* **Schema Validation:** kiểm tra mọi file SARIF sinh ra từ `normalizer.py` hợp lệ với `schemas/cra_security_sarif.schema.json` và `SARIF 2.1.0`.
* **E2E Benchmark (`OQ3`):**
  * `web-api`: chạy `code-security-agent` và `pentest-agent` (chế độ staging + kiểm chứng profile production dry-run qua `roe_guard`) trên **OWASP Juice Shop**.
  * `mobile`: chạy `code-security-agent` + playbook `mobile` trên **OWASP MASTG/DIVA**.
  * `firmware-iot`: chạy `code-security-agent` + `cra-compliance-agent` trên **firmware/IoT `CWE-1194` mẫu**, xác nhận `assess_product()` trả đúng control IEC 62443 / CRA.
  * Ngưỡng nghiệm thu v1: recall High/Critical ≥ 80%, FP ≤ 20% (Code Security), 0 sự cố production (Pentest), 100% mục CRA Annex I/IV có trạng thái và không bịa mã CVE/CWE/CRA.

---

<!-- Provenance: Indicates initial structural drafting via EGM. -->

*Drafted with EGM*
