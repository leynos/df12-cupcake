.PHONY: all check check-fmt test-policies lint-md lint-mermaid help

POLICY_DIRS := .cupcake/system .cupcake/policies/claude
TEST_DIR := tests/policies
MD_FILES := README.md docs/*.md

all: check ## Run every available check

check: check-fmt test-policies lint-md lint-mermaid ## Run all checks

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
	awk 'BEGIN {FS = ":.*?## "}; {printf "%-16s %s\n", $$1, $$2}'

check-fmt: ## Check Rego formatting with opa or conftest
	@if command -v opa >/dev/null 2>&1; then \
		test -z "$$(opa fmt --list $(POLICY_DIRS) $(TEST_DIR))"; \
	elif command -v conftest >/dev/null 2>&1; then \
		conftest fmt --check $(POLICY_DIRS) $(TEST_DIR); \
	else \
		echo "error: need opa or conftest on PATH" >&2; exit 1; \
	fi

# Prefer the OPA CLI; fall back to Conftest, which embeds OPA. Neither is
# installed by this Makefile.
test-policies: ## Run Rego unit tests with opa or conftest
	@if command -v opa >/dev/null 2>&1; then \
		opa check $(POLICY_DIRS) $(TEST_DIR) && \
		opa test -v $(POLICY_DIRS) $(TEST_DIR); \
	elif command -v conftest >/dev/null 2>&1; then \
		conftest verify $(addprefix --policy ,$(POLICY_DIRS) $(TEST_DIR)); \
	else \
		echo "error: need opa or conftest on PATH" >&2; exit 1; \
	fi

lint-md: ## Lint Markdown with markdownlint-cli2
	@command -v markdownlint-cli2 >/dev/null 2>&1 || \
		{ echo "error: markdownlint-cli2 not on PATH" >&2; exit 1; }
	markdownlint-cli2 $(MD_FILES)

lint-mermaid: ## Validate Mermaid diagrams with nixie
	@command -v nixie >/dev/null 2>&1 || \
		{ echo "error: nixie not on PATH" >&2; exit 1; }
	nixie $(MD_FILES)
