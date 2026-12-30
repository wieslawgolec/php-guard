# Makefile — builds guard.so (php-guard) for all detected PHP versions and
# provides install / uninstall / enable / disable / test targets.
#
# Supported PHP versions are those for which a matching phpizeX.Y binary
# is found (e.g. /usr/bin/phpize8.7).  For each version the extension
# directory is discovered via php-configX.Y --extension-dir, and the
# SAPI‑specific conf.d directories are scanned under /etc/php/<version>/.

PHP_VERSIONS := $(shell for f in /usr/bin/phpize[0-9]*; do \
	[ -f "$$f" ] && [ -x "$$f" ] && printf '%s\0' "$$f"; \
done | sed -z -nE 's|^/usr/bin/phpize([0-9]+\.[0-9]+)$$|\1|p' \
	| tr '\0' '\n' | sort -V)

EXT_NAME     := php-guard
MODULE       := guard.so
MODS_AVAIL   := /etc/php/$(1)/mods-available
CONF_D       := /etc/php/$(1)/$(2)/conf.d
EXT_DIR      := $(shell php-config$(1) --extension-dir 2>/dev/null)

# Keep build-* out of .PHONY so GNU Make matches the build-% pattern rule.
.PHONY: all clean install uninstall enable disable test hooks FORCE

# ----------------------------------------------------------------------
# Build
# ----------------------------------------------------------------------
ifeq ($(strip $(PHP_VERSIONS)),)
all install uninstall enable disable:
	@echo "ERROR: PHP_VERSIONS is empty; no PHP versions detected (expected /usr/bin/phpizeX.Y)" >&2; exit 1
endif

all: $(addprefix build-,$(PHP_VERSIONS))

FORCE:

build-%: FORCE
	bash ./build.sh "$*"

clean:
	rm -rf build

# ----------------------------------------------------------------------
# Development helpers
# ----------------------------------------------------------------------
# Enable the auto-format pre-commit hook: git runs .githooks/pre-commit
# on every commit, which formats the CHANGED LINES of the staged .c/.h
# files with clang-format (.clang-format) and re-stages the result.
# Untouched code is never reformatted; unstaged work is never pulled
# into the commit; clang-format missing only warns (set
# GUARD_STRICT_FORMAT=1 to make it fail instead).
hooks:
	git config core.hooksPath .githooks
	@echo "Enabled: commits now run .githooks/pre-commit (clang-format on staged C/H files)."

# ----------------------------------------------------------------------
# Install / Uninstall
# ----------------------------------------------------------------------
install: $(addprefix install-,$(PHP_VERSIONS))

install-%: build-% FORCE
	@echo "=== Installing php-guard for PHP $* ==="
	@set -e; \
	extdir=$$(php-config$* --extension-dir 2>/dev/null || true); \
	if [ -z "$$extdir" ]; then \
		echo "ERROR: cannot determine extension directory for PHP $*"; \
		exit 1; \
	fi; \
	cp build/php$*/modules/$(MODULE) "$$extdir/"; \
	echo "Copied $(MODULE) to $$extdir"; \
	mods=$$(printf '%s' "/etc/php/$*/mods-available"); \
	if [ -d "$$mods" ]; then \
		printf 'extension=%s\n' "$(MODULE)" > "$$mods/$(EXT_NAME).ini"; \
		echo "Created $$mods/$(EXT_NAME).ini"; \
	fi; \
	for sapi in cli fpm cgi apache2; do \
		confd="/etc/php/$*/$$sapi/conf.d"; \
		if [ -d "$$confd" ]; then \
			if [ -f "$$mods/$(EXT_NAME).ini" ]; then \
				ln -sf "$$mods/$(EXT_NAME).ini" \
				       "$$confd/20-$(EXT_NAME).ini"; \
				echo "Enabled for SAPI: $$sapi ($$confd)"; \
			else \
				printf 'extension=%s\n' "$(MODULE)" \
				       > "$$confd/20-$(EXT_NAME).ini"; \
				echo "Created ini for SAPI: $$sapi ($$confd)"; \
			fi; \
		fi; \
	done; \
	echo "Installation for PHP $* complete."

uninstall: $(addprefix uninstall-,$(PHP_VERSIONS))

uninstall-%: disable-% FORCE
	@echo "=== Uninstalling php-guard for PHP $* ==="
	@set -e; \
	extdir=$$(php-config$* --extension-dir 2>/dev/null || true); \
	if [ -n "$$extdir" ] && [ -f "$$extdir/$(MODULE)" ]; then \
		rm -f "$$extdir/$(MODULE)"; \
		echo "Removed $(MODULE) from $$extdir"; \
	fi; \
	mods="/etc/php/$*/mods-available"; \
	if [ -f "$$mods/$(EXT_NAME).ini" ]; then \
		rm -f "$$mods/$(EXT_NAME).ini"; \
		echo "Removed $$mods/$(EXT_NAME).ini"; \
	fi

# ----------------------------------------------------------------------
# Enable / Disable (symlink management)
# ----------------------------------------------------------------------
enable: $(addprefix enable-,$(PHP_VERSIONS))

enable-%: FORCE
	@echo "=== Enabling php-guard for PHP $* ==="
	@set -e; \
	mods="/etc/php/$*/mods-available"; \
	if [ ! -f "$$mods/$(EXT_NAME).ini" ]; then \
		printf 'extension=%s\n' "$(MODULE)" \
		       > "$$mods/$(EXT_NAME).ini"; \
		echo "Created $$mods/$(EXT_NAME).ini"; \
	fi; \
	for sapi in cli fpm cgi apache2; do \
		confd="/etc/php/$*/$$sapi/conf.d"; \
		if [ -d "$$confd" ]; then \
			ln -sf "$$mods/$(EXT_NAME).ini" \
			       "$$confd/20-$(EXT_NAME).ini"; \
			echo "Enabled for SAPI: $$sapi"; \
		fi; \
	done

disable: $(addprefix disable-,$(PHP_VERSIONS))

disable-%: FORCE
	@echo "=== Disabling php-guard for PHP $* ==="
	@set -e; \
	for sapi in cli fpm cgi apache2; do \
		link="/etc/php/$*/$$sapi/conf.d/20-$(EXT_NAME).ini"; \
		if [ -L "$$link" ]; then \
			rm -f "$$link"; \
			echo "Disabled for SAPI: $$sapi"; \
		fi; \
	done

# ----------------------------------------------------------------------
# Test
# ----------------------------------------------------------------------
test: all
	@for v in $(PHP_VERSIONS); do \
		echo "=== Testing PHP $$v ==="; \
		mod="$$(pwd)/build/php$$v/modules/$(MODULE)"; \
		if [ ! -f "$$mod" ]; then \
			echo "Missing module: $$mod" >&2; \
			exit 1; \
		fi; \
		php=$$(php-config$$v --php-binary 2>/dev/null) || php=php$$v; \
		"$$php" -n -d extension="$$mod" -r 'exit(extension_loaded("guard") ? 0 : 1);' || { \
			echo "Failed to load extension guard from $$mod" >&2; \
			exit 1; \
		}; \
		found=0; \
		for t in tests/test_*.php; do \
			if [ -f "$$t" ]; then \
				found=1; \
				echo "Running $$t"; \
				"$$php" -d extension="$$mod" "$$t" || exit 1; \
			fi; \
		done; \
		if [ "$$found" -eq 0 ]; then \
			echo "No test files found matching tests/test_*.php" >&2; \
			exit 1; \
		fi; \
	done

# ----------------------------------------------------------------------
# Help
# ----------------------------------------------------------------------
help:
	@echo "Available targets:"
	@echo "  all            – build for all detected PHP versions"
	@echo "  clean          – remove build directory"
	@echo "  install        – install .so and enable for all SAPIs"
	@echo "  uninstall      – remove .so and disable for all SAPIs"
	@echo "  enable         – create symlinks to enable the extension"
	@echo "  disable        – remove symlinks to disable the extension"
	@echo "  test           – build and run PHP tests with the extension loaded"
