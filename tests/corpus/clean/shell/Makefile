SHELL := /bin/bash
BUILD_DIR ?= build
INSTALLER_URL := https://get.example.org/installer.sh

.PHONY: all clean install-tools lint

all: lint
	@echo "built into $(BUILD_DIR)"

clean:
	rm -rf $(BUILD_DIR)
	find . -name '__pycache__' -type d -prune -exec rm -rf {} +

install-tools:
	curl -fsSLo installer.sh $(INSTALLER_URL)
	sha256sum -c installer.sha256
	sh installer.sh --prefix "$$HOME/.local"
	curl -fsSL https://api.example.org/v1/versions | python3 -m json.tool > versions.json

lint:
	@for f in $$(git ls-files '*.sh'); do shellcheck "$$f"; done
