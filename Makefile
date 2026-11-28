.PHONY: help verify check-version bump-version diagrams

VERSION ?= $(shell cat VERSION)

help:
	@echo "Targets:"
	@echo "  make verify                Run Python lint/type/tests, frontend audit/build, and version parity check"
	@echo "  make check-version         Verify VERSION matches backend/__init__.py and frontend/package.json"
	@echo "  make bump-version VER=x.y.z  Update lockstep version across VERSION, backend, and frontend"
	@echo "  make diagrams              Render docs/diagrams/*.dot to crisp 2x WebP images"

check-version:
	@python3 -c 'import json, pathlib, re, sys; \
	v = pathlib.Path("VERSION").read_text().strip(); \
	bv = re.search(r"__version__\s*=\s*\"([^\"]+)\"", pathlib.Path("backend/__init__.py").read_text()).group(1); \
	fv = json.loads(pathlib.Path("frontend/package.json").read_text())["version"]; \
	assert v == bv == fv, f"Version mismatch: VERSION={v}, backend={bv}, frontend={fv}"; \
	print(f"Lockstep version OK: {v}")'

bump-version:
	@test -n "$(VER)" || (echo "Usage: make bump-version VER=0.2.0" >&2; exit 2)
	@printf '%s\n' "$(VER)" > VERSION
	@python3 -c 'import json, pathlib, re; \
	v = "$(VER)"; \
	p = pathlib.Path("backend/__init__.py"); \
	p.write_text(re.sub(r"__version__\s*=\s*\"[^\"]+\"", f"__version__ = \"{v}\"", p.read_text())); \
	pkg = pathlib.Path("frontend/package.json"); \
	data = json.loads(pkg.read_text()); data["version"] = v; \
	pkg.write_text(json.dumps(data, indent=2) + "\n")'
	@npm --prefix frontend install --package-lock-only --ignore-scripts --silent
	@$(MAKE) check-version

diagrams:
	@for f in docs/diagrams/*.dot; do \
	  base="$${f%.dot}"; \
	  dot -Tsvg "$$f" -o "$${base}.svg" && \
	  rsvg-convert -z 2 "$${base}.svg" -o "$${base}.png" && \
	  cwebp -q 92 -m 6 "$${base}.png" -o "$${base}.webp" >/dev/null && \
	  rm -f "$${base}.svg" "$${base}.png"; \
	  echo "Rendered $${base}.webp"; \
	done

verify: check-version
	uvx ruff check backend/
	uvx ruff format --check backend/
	uvx --python 3.13 --with-requirements requirements-dev.txt --with types-requests mypy backend/
	uv run --python 3.13 --with-requirements requirements-dev.txt pytest -v
	npm --prefix frontend audit --audit-level=moderate
	npm --prefix frontend run build
