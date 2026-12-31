SHELL := /bin/bash
.PHONY: help deps sync sync-vuln-db check-scanners install-scanners build ingest test doctor services-up services-stop start stop restart status logs

VENV_PY     := .venv/bin/python
UV          := uv
VULN_DB_DIR ?= .cache/vuln-db
HOST        ?= 127.0.0.1
PORT        ?= 8795
TRANSPORT   ?= streamable-http
EMBED_DEV   ?= mps
FALKOR_HOST      ?= 127.0.0.1
FALKOR_PORT      ?= 6379
GRAPH            ?= cra_security_kg
QDRANT_URL       ?= http://127.0.0.1:6333
COLLECTION       ?= cra_security_nodes
FALKOR_CONTAINER ?= cortex-falkordb
QDRANT_CONTAINER ?= cortex-qdrant
FALKOR_IMAGE     ?= falkordb/falkordb:latest
QDRANT_IMAGE     ?= qdrant/qdrant:latest
RUN_DIR          := .run
PID_FILE    := $(RUN_DIR)/mcp.pid
LOG_FILE    := $(RUN_DIR)/mcp.log
ARGS        ?=

help: ## Show available make targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}'

deps: ## Create .venv and install Python dependencies via uv
	@command -v $(UV) >/dev/null 2>&1 || { echo "ERROR: uv not found. Install from https://astral.sh/uv"; exit 1; }
	@test -x $(VENV_PY) || $(UV) venv .venv
	@$(UV) pip install --python $(VENV_PY) falkordb qdrant-client fastmcp sentence-transformers torch pyyaml pytest jsonschema

sync: ## Download / refresh CRA, IEC 62443, OWASP, SBOM, CWE-1194, and CVE v5 datasets
	@chmod +x scripts/sync_datasets.sh
	@./scripts/sync_datasets.sh

sync-vuln-db: ## Download offline vulnerability DB for Trivy (and note OSV-Scanner)
	@command -v trivy >/dev/null 2>&1 || { echo "ERROR: trivy not found. Install via 'brew install trivy' or https://trivy.dev"; exit 1; }
	@mkdir -p $(VULN_DB_DIR)
	@trivy --cache-dir $(VULN_DB_DIR) image --download-db-only
	@if command -v osv-scanner >/dev/null 2>&1; then \
		echo "[sync-vuln-db] osv-scanner detected (uses online OSV API or local DB mirror if configured)."; \
	else \
		echo "[sync-vuln-db] INFO: osv-scanner not installed (optional)."; \
	fi

check-scanners: ## Audit installed static, extended, and pentest security scanners
	@chmod +x scripts/install_scanners.sh
	@./scripts/install_scanners.sh --check

install-scanners: ## Install security scanners by group (override with GROUP=core|extended|pentest|all)
	@chmod +x scripts/install_scanners.sh
	@./scripts/install_scanners.sh --group $(or $(GROUP),core)

build: deps sync ## Sync deps, download datasets, build graph JSONL, and syntax-check scripts
	@$(VENV_PY) -m py_compile build_graph.py ingest_graph_rag.py cra_graphrag_mcp.py
	@if compgen -G "security_suite/*.py" >/dev/null; then $(VENV_PY) -m py_compile security_suite/*.py; fi
	@$(VENV_PY) build_graph.py $(ARGS)
	@echo "[build] Done. Output ready in graph-output/"

test: ## Run unit tests (excluding integration tests)
	@$(VENV_PY) -m pytest tests/ -m "not integration" -q

ingest: ## Push graph-output JSONL into FalkorDB and Qdrant (override with ARGS="--reset")
	@test -f graph-output/nodes.jsonl || { echo "ERROR: graph-output/nodes.jsonl missing. Run 'make build' first."; exit 1; }
	@EMBED_DEVICE=$(EMBED_DEV) FALKORDB_HOST=$(FALKOR_HOST) FALKORDB_PORT=$(FALKOR_PORT) FALKORDB_GRAPH=$(GRAPH) \
		QDRANT_URL=$(QDRANT_URL) QDRANT_COLLECTION=$(COLLECTION) \
		$(VENV_PY) ingest_graph_rag.py $(ARGS)

doctor: ## Check environment, dependencies, services, datasets, and MCP readiness
	@echo "=== CRA GraphRAG Doctor ==="
	@missing=0; \
	check_cmd() { command -v "$$1" >/dev/null 2>&1 && echo "  [OK]   cmd: $$1" || { echo "  [MISS] cmd: $$1"; missing=1; }; }; \
	check_path() { [ -e "$$1" ] && echo "  [OK]   path: $$1" || { echo "  [MISS] path: $$1"; missing=1; }; }; \
	check_cmd uv; \
	check_cmd git; \
	check_cmd curl; \
	check_cmd unzip; \
	check_cmd python3; \
	check_path "$(VENV_PY)"; \
	if [ -x "$(VENV_PY)" ]; then \
		for mod in falkordb qdrant_client fastmcp sentence_transformers torch yaml pytest jsonschema; do \
			$(VENV_PY) -c "import $$mod" >/dev/null 2>&1 && echo "  [OK]   pkg: $$mod" || { echo "  [MISS] pkg: $$mod"; missing=1; }; \
		done; \
	fi; \
	for opt_cmd in trivy osv-scanner; do \
		command -v "$$opt_cmd" >/dev/null 2>&1 && echo "  [OK]   opt cmd: $$opt_cmd" || echo "  [WARN] opt cmd missing: $$opt_cmd (run 'make sync-vuln-db' after installing)"; \
	done; \
	[ -d "$(VULN_DB_DIR)" ] && echo "  [OK]   opt path: $(VULN_DB_DIR)" || echo "  [WARN] opt path missing: $(VULN_DB_DIR) (run 'make sync-vuln-db')"; \
	check_path "cra-datasets/ciso-assistant-frameworks/backend/library/libraries/cra-regulation-annexes.yaml"; \
	check_path "cra-datasets/ciso-assistant-frameworks/backend/library/libraries/iec-62443-4-2-2019.yaml"; \
	check_path "cra-datasets/owasp/ASVS/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json"; \
	check_path "cra-datasets/hardware/cwe/1194.xml"; \
	ls cra-datasets/cve/*_delta_CVEs_at_0400Z.zip >/dev/null 2>&1 && echo "  [OK]   cve delta zip" || { echo "  [MISS] cve delta zip"; missing=1; }; \
	check_path "graph-output/nodes.jsonl"; \
	check_path "graph-output/edges.jsonl"; \
	if ls "$$HOME/.cache/huggingface/hub/models--BAAI--bge-m3" >/dev/null 2>&1; then \
		echo "  [OK]   local model cache: BAAI/bge-m3"; \
	else \
		echo "  [MISS] local model cache: BAAI/bge-m3"; missing=1; \
	fi; \
	python3 -c "import socket; s=socket.create_connection(('$(FALKOR_HOST)', $(FALKOR_PORT)), 1); s.close()" >/dev/null 2>&1 \
		&& echo "  [OK]   FalkorDB reachable ($(FALKOR_HOST):$(FALKOR_PORT))" \
		|| { echo "  [MISS] FalkorDB unreachable ($(FALKOR_HOST):$(FALKOR_PORT)) — run 'make services-up'"; missing=1; }; \
	curl -sf "$(QDRANT_URL)/collections" >/dev/null 2>&1 \
		&& echo "  [OK]   Qdrant reachable ($(QDRANT_URL))" \
		|| { echo "  [MISS] Qdrant unreachable ($(QDRANT_URL)) — run 'make services-up'"; missing=1; }; \
	if [ -f "$(PID_FILE)" ] && kill -0 "$$(cat $(PID_FILE))" 2>/dev/null; then \
		echo "  [OK]   MCP server running (pid $$(cat $(PID_FILE)), http://$(HOST):$(PORT)/mcp)"; \
	else \
		echo "  [WARN] MCP server not running (run 'make start')"; \
	fi; \
	if [ $$missing -eq 0 ]; then \
		echo "=== Result: ALL REQUIRED CHECKS PASSED ==="; \
	else \
		echo "=== Result: SOME CHECKS FAILED (see [MISS] above) ==="; exit 1; \
	fi

services-up: ## Ensure FalkorDB & Qdrant Docker containers are running (localhost-bound)
	@command -v docker >/dev/null 2>&1 || { echo "ERROR: docker not found. Install Docker Desktop / Colima / Docker Engine."; exit 1; }
	@docker info >/dev/null 2>&1 || { echo "ERROR: Docker daemon is not running. Start Docker first."; exit 1; }
	@if python3 -c "import socket; s=socket.create_connection(('$(FALKOR_HOST)', $(FALKOR_PORT)), 1); s.close()" >/dev/null 2>&1; then \
		echo "[services] FalkorDB already reachable at $(FALKOR_HOST):$(FALKOR_PORT)"; \
	elif docker ps -a --format '{{.Names}}' | grep -qx "$(FALKOR_CONTAINER)"; then \
		echo "[services] Starting existing container $(FALKOR_CONTAINER)..."; \
		docker start "$(FALKOR_CONTAINER)" >/dev/null; \
	else \
		echo "[services] Creating and starting $(FALKOR_CONTAINER) ($(FALKOR_IMAGE))..."; \
		docker run -d --name "$(FALKOR_CONTAINER)" -p 127.0.0.1:$(FALKOR_PORT):6379 "$(FALKOR_IMAGE)" >/dev/null; \
	fi
	@if curl -sf "$(QDRANT_URL)/collections" >/dev/null 2>&1; then \
		echo "[services] Qdrant already reachable at $(QDRANT_URL)"; \
	elif docker ps -a --format '{{.Names}}' | grep -qx "$(QDRANT_CONTAINER)"; then \
		echo "[services] Starting existing container $(QDRANT_CONTAINER)..."; \
		docker start "$(QDRANT_CONTAINER)" >/dev/null; \
	else \
		echo "[services] Creating and starting $(QDRANT_CONTAINER) ($(QDRANT_IMAGE))..."; \
		docker run -d --name "$(QDRANT_CONTAINER)" -p 127.0.0.1:6333:6333 -p 127.0.0.1:6334:6334 "$(QDRANT_IMAGE)" >/dev/null; \
	fi
	@for i in $$(seq 1 15); do \
		python3 -c "import socket; s=socket.create_connection(('$(FALKOR_HOST)', $(FALKOR_PORT)), 1); s.close()" >/dev/null 2>&1 && \
		curl -sf "$(QDRANT_URL)/collections" >/dev/null 2>&1 && \
		{ echo "[services] FalkorDB and Qdrant are ready."; exit 0; }; \
		sleep 1; \
	done; \
	echo "ERROR: Timed out waiting for FalkorDB/Qdrant readiness."; exit 1

services-stop: ## Stop FalkorDB & Qdrant Docker containers (if running)
	@for c in "$(FALKOR_CONTAINER)" "$(QDRANT_CONTAINER)"; do \
		if docker ps --format '{{.Names}}' | grep -qx "$$c"; then \
			echo "[services] Stopping $$c..."; \
			docker stop "$$c" >/dev/null; \
		fi; \
	done

start: services-up ## Ensure Docker stores are up and start MCP server in background (streamable-http)
	@mkdir -p $(RUN_DIR)
	@if [ -f "$(PID_FILE)" ] && kill -0 "$$(cat $(PID_FILE))" 2>/dev/null; then \
		echo "[start] MCP server already running (pid $$(cat $(PID_FILE))) at http://$(HOST):$(PORT)/mcp"; \
		exit 0; \
	fi
	@rm -f "$(PID_FILE)"
	@nohup env EMBED_DEVICE=$(EMBED_DEV) \
		FALKORDB_HOST=$(FALKOR_HOST) FALKORDB_PORT=$(FALKOR_PORT) FALKORDB_GRAPH=$(GRAPH) \
		QDRANT_URL=$(QDRANT_URL) QDRANT_COLLECTION=$(COLLECTION) \
		$(VENV_PY) cra_graphrag_mcp.py --transport $(TRANSPORT) --host $(HOST) --port $(PORT) \
		> "$(LOG_FILE)" 2>&1 < /dev/null & echo $$! > "$(PID_FILE)"
	@sleep 2
	@if kill -0 "$$(cat $(PID_FILE))" 2>/dev/null; then \
		echo "[start] MCP server started (pid $$(cat $(PID_FILE))) -> http://$(HOST):$(PORT)/mcp"; \
		echo "[start] Log: $(LOG_FILE)"; \
	else \
		echo "[start] FAILED to start. Recent log:"; tail -n 20 "$(LOG_FILE)"; rm -f "$(PID_FILE)"; exit 1; \
	fi

stop: ## Stop background MCP server
	@if [ ! -f "$(PID_FILE)" ]; then \
		echo "[stop] MCP server not running (no PID file)."; \
		exit 0; \
	fi
	@pid=$$(cat "$(PID_FILE)"); \
	if kill -0 "$$pid" 2>/dev/null; then \
		kill "$$pid"; \
		for i in 1 2 3 4 5; do kill -0 "$$pid" 2>/dev/null || break; sleep 0.5; done; \
		kill -0 "$$pid" 2>/dev/null && kill -9 "$$pid" || true; \
		echo "[stop] Stopped MCP server (pid $$pid)."; \
	else \
		echo "[stop] Stale PID file removed (pid $$pid not running)."; \
	fi
	@rm -f "$(PID_FILE)"

restart: stop start ## Restart background MCP server

status: ## Show MCP server, FalkorDB, and Qdrant status
	@echo "=== MCP Server ==="
	@if [ -f "$(PID_FILE)" ] && kill -0 "$$(cat $(PID_FILE))" 2>/dev/null; then \
		echo "  RUNNING (pid $$(cat $(PID_FILE))) -> http://$(HOST):$(PORT)/mcp"; \
	else \
		echo "  STOPPED"; \
	fi
	@echo "=== Stores ==="
	@$(VENV_PY) -c "import os; from falkordb import FalkorDB; g=FalkorDB(host='$(FALKOR_HOST)',port=$(FALKOR_PORT)).select_graph('$(GRAPH)'); print(f'  FalkorDB $(GRAPH): {g.query(\"MATCH (n) RETURN count(n)\").result_set[0][0]} nodes, {g.query(\"MATCH ()-[r]->() RETURN count(r)\").result_set[0][0]} edges')" 2>/dev/null || echo "  FalkorDB: unavailable"
	@$(VENV_PY) -c "from qdrant_client import QdrantClient; c=QdrantClient(url='$(QDRANT_URL)',timeout=5,check_compatibility=False); info=c.get_collection('$(COLLECTION)'); print(f'  Qdrant $(COLLECTION): {info.points_count} points')" 2>/dev/null || echo "  Qdrant: unavailable"
	@if [ -f "$(LOG_FILE)" ]; then echo "=== Recent MCP Log ==="; tail -n 5 "$(LOG_FILE)"; fi

logs: ## Tail MCP server log
	@test -f "$(LOG_FILE)" && tail -n 40 "$(LOG_FILE)" || echo "No log file yet ($(LOG_FILE))."
