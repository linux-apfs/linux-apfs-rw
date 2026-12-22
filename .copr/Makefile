# .copr/Makefile — Fedora COPR make_srpm builder for apfs-kmod and apfs-utils
#
# COPR invokes:
#   make -f .copr/Makefile srpm outdir="<OUTDIR>" spec="<SPEC>"
#
# Supports building either package from this repository:
#   - specs/apfs-kmod.spec  (akmod-apfs kernel module)
#   - specs/apfs-utils.spec (userspace /usr/sbin/mount.apfs helper + apfs-kmod-common)

REPO_ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
OUTDIR    ?= $(outdir)
ifeq ($(strip $(OUTDIR)),)
override OUTDIR := $(REPO_ROOT)/srpms
else
override OUTDIR := $(abspath $(OUTDIR))
endif

SPEC_BASENAME := $(if $(strip $(spec)),$(notdir $(spec)),apfs-kmod.spec)
VERSION       := $(shell sed -n 's/^PACKAGE_VERSION="\([^"]*\)"/\1/p' "$(REPO_ROOT)/dkms.conf")
TARBALL_NAME  := linux-apfs-rw-crypto-$(VERSION)
TOPDIR        := $(REPO_ROOT)/.copr-rpmbuild

.PHONY: srpm srpm-kmod srpm-utils srpm-all _prepare_sources

srpm:
	@if [ "$(SPEC_BASENAME)" = "apfs-utils.spec" ]; then \
		$(MAKE) -f "$(REPO_ROOT)/.copr/Makefile" srpm-utils OUTDIR="$(OUTDIR)"; \
	else \
		$(MAKE) -f "$(REPO_ROOT)/.copr/Makefile" srpm-kmod OUTDIR="$(OUTDIR)"; \
	fi

_prepare_sources:
	@if ! command -v rpmbuild >/dev/null 2>&1; then \
		if command -v dnf >/dev/null 2>&1; then \
			dnf -y install rpm-build tar gzip; \
		else \
			echo "Error: rpmbuild not found" >&2; exit 1; \
		fi; \
	fi
	@rm -rf "$(TOPDIR)"
	@mkdir -p "$(TOPDIR)/SOURCES" "$(TOPDIR)/SPECS" "$(TOPDIR)/SRPMS" "$(OUTDIR)"
	@tar --exclude-vcs \
		--exclude='./.copr-rpmbuild' \
		--exclude='./build' \
		--exclude='./srpms' \
		--exclude='./specs' \
		--exclude='./version.h' \
		--exclude='*.a' \
		--exclude='*.d' \
		--exclude='*.o' \
		--exclude='*.ko' \
		--exclude='*.mod' \
		--exclude='*.mod.c' \
		--exclude='*.cmd' \
		--exclude='Module.symvers' \
		--exclude='modules.order' \
		--transform='s,^\.,$(TARBALL_NAME),' \
		-czf "$(TOPDIR)/SOURCES/$(TARBALL_NAME).tar.gz" \
		-C "$(REPO_ROOT)" .

srpm-kmod: _prepare_sources
	@cp "$(REPO_ROOT)/specs/apfs-kmod.spec" "$(TOPDIR)/SPECS/apfs-kmod.spec"
	@rpmbuild -bs --define "_topdir $(TOPDIR)" "$(TOPDIR)/SPECS/apfs-kmod.spec"
	@cp -v "$(TOPDIR)/SRPMS/"apfs-kmod-*.src.rpm "$(OUTDIR)/"
	@rm -rf "$(TOPDIR)"

srpm-utils: _prepare_sources
	@cp "$(REPO_ROOT)/specs/apfs-utils.spec" "$(TOPDIR)/SPECS/apfs-utils.spec"
	@rpmbuild -bs --define "_topdir $(TOPDIR)" "$(TOPDIR)/SPECS/apfs-utils.spec"
	@cp -v "$(TOPDIR)/SRPMS/"apfs-utils-*.src.rpm "$(OUTDIR)/"
	@rm -rf "$(TOPDIR)"

srpm-all:
	@$(MAKE) -f "$(REPO_ROOT)/.copr/Makefile" srpm-kmod OUTDIR="$(OUTDIR)"
	@$(MAKE) -f "$(REPO_ROOT)/.copr/Makefile" srpm-utils OUTDIR="$(OUTDIR)"
