=================================================
Apple File System for Linux (Encryption-Enabled)
=================================================

The Apple File System (APFS) is the copy-on-write filesystem used on Apple
devices. This fork of ``linux-apfs-rw`` adds software-encrypted APFS support
using a split userspace mount helper (``mount.apfs``) and Linux kernel keyring
architecture (``xts(aes)``).

It targets Linux kernels from 4.12 onward, with primary testing on modern 6.x
kernels. Read-only support is also hardened for 16 KiB and 64 KiB page-size
kernels (such as ARM64 / Apple Silicon Linux).

Features
========

- **Software-encrypted APFS (``APFS_FS_ONEKEY``)**:

  - **Read-only by default** for software-encrypted macOS volumes, including
    native APFS 256-bit Volume Encryption Keys (VEKs), CoreStorage /
    FileVault-migrated 128-bit VEKs (with SHA-256 tweak key expansion), and
    volumes with completed encryption rolling.
  - **Opt-in experimental encrypted read-write** (``-o readwrite``) on 4 KiB
    page/block kernels: CoW-decrypts encrypted catalog B-tree nodes, edits
    metadata in plaintext while uncommitted, computes Fletcher-64 checksums
    before encrypting metadata in-place and file data via block-device staging
    buffers at commit time, encrypts dstream xattrs, and preserves
    ``APFS_FS_ONEKEY`` extent ``crypto_id`` tweak semantics across splits,
    head/tail shrinks, sparse holes, and clones.
  - Hardware-accelerated kernel ``xts(aes)`` decryption/encryption across
    catalog metadata nodes, regular file folios/pages (including
    ``readahead``), sparse holes, dstream xattrs, and APFS-compressed
    (``decmpfs``) streams.

- **Self-contained userspace helper (``mount.apfs``)**:

  - Links only against system OpenSSL (``libcrypto``) and ``libkeyutils``
    (no external git submodules required).
  - Inspects container checkpoints, object maps, volume superblocks, and
    encrypted container/volume keybags (compatible with OpenSSL 3.x).
  - Prompts securely on ``/dev/tty`` (displaying any macOS password hint) or
    reads passphrases non-interactively via ``passphrase_fd=<fd>``.
  - Injects the unwrapped VEK into ``KEY_SPEC_PROCESS_KEYRING`` as
    ``apfs:vek:<lowercase-uuid>``, scrubs sensitive memory with
    ``OPENSSL_cleanse()`` / ``memzero_explicit()``, and invokes ``mount(2)``.
  - Supports pre-loaded raw VEKs already present in the thread, process, or
    session keyring (for example, offline-recovered keys when a container
    keybag is hardware-wrapped).

- **Data-safety protections**:

  - All mounts default to read-only, opening the block device read-only and
    rejecting ``mount -o remount,rw`` with ``-EROFS``.
  - Writes are strictly blocked on 16 KiB / 64 KiB page-size kernels,
    mismatched block sizes, snapshots, sealed volumes, non-``ONEKEY`` or PFK
    volumes, concurrent read-write sibling volumes in the same container, and
    unencrypted sibling volumes (such as ``Preboot``) inside an encrypted
    container.

Known limitations
=================

This driver is the result of reverse engineering without an official write
specification or a Linux ``fsck_apfs`` repair tool. All volumes therefore mount
read-only by default, and ``-o readwrite`` carries a real risk of data
corruption—always back up important data first and test on a disposable disk
image (verifying with macOS ``fsck_apfs -n``) before trusting real drives.

Unsupported configurations:

- **Apple T2 / Apple Silicon hardware-encrypted drives**: Internal drives whose
  keybags are wrapped by the T2 / Secure Enclave cannot be unwrapped from a
  passphrase on Linux (pre-injected offline-recovered VEKs may still be mounted
  read-only).
- **Per-file-key (PFK / iOS) volumes** (``APFS_INCOMPAT_PFK``).
- **Interrupted encryption rolling** (``apfs_er_state_oid != 0``): finish
  encrypting or decrypting the volume on macOS before mounting.
- **Writes on unsupported layouts**: Fusion drives, sealed volumes, snapshots,
  and non-4 KiB page-size or non-4 KiB block-size setups are read-only only.

Build & Install
===============

Prerequisites
-------------

Install the Linux kernel headers matching your running kernel along with a
C/C++17 toolchain, CMake, OpenSSL development headers, and ``libkeyutils``
development headers::

	# Debian / Ubuntu
	sudo apt-get install build-essential cmake linux-headers-$(uname -r) \
		libssl-dev libkeyutils-dev

	# Fedora / RHEL / Rocky / Alma
	sudo dnf install gcc gcc-c++ make cmake kernel-headers kernel-devel \
		openssl-devel keyutils-libs-devel

	# Arch / Manjaro
	sudo pacman -Sy base-devel cmake linux-headers openssl keyutils

1. Build and install the kernel module (``apfs.ko``)
----------------------------------------------------

From the repository root::

	make
	sudo make install
	sudo depmod -a
	sudo modprobe apfs

To test the module directly from the build tree without installing::

	sudo modprobe libcrc32c
	sudo insmod apfs.ko

If Secure Boot is enabled on your system, sign ``apfs.ko`` with an enrolled MOK
key before loading it.

2. Build and install the userspace mount helper (``mount.apfs``)
----------------------------------------------------------------

Install ``mount.apfs`` under ``/usr/sbin`` (using ``-DCMAKE_INSTALL_PREFIX=/usr``)
so ``mount -t apfs`` automatically discovers and invokes it::

	cmake -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr
	cmake --build build -j
	sudo cmake --install build

Mount
=====

Mount an APFS volume (unencrypted or encrypted) read-only::

	sudo mkdir -p /mnt/apfs
	sudo mount -t apfs /dev/sdX2 /mnt/apfs

For an encrypted volume, ``mount.apfs`` automatically inspects the keybag,
prompts for your passphrase on ``/dev/tty``, loads the VEK into the kernel
keyring, and mounts the volume read-only.

Mount a specific volume index (default is ``vol=0``)::

	sudo mount -t apfs -o vol=1 /dev/sdX2 /mnt/apfs

Supply a passphrase non-interactively via file descriptor::

	printf '%s\n' "$PASSPHRASE" | sudo mount -t apfs -o passphrase_fd=0 /dev/sdX2 /mnt/apfs

Mount using a pre-injected 32-byte (or 64-byte) raw VEK in the session keyring::

	keyctl padd user "apfs:vek:<lowercase-volume-uuid>" @s < vek.bin
	sudo mount -t apfs -o ro /dev/sdX2 /mnt/apfs

Enable experimental read-write support on a 4 KiB page/block kernel (unencrypted
volumes or unlocked ``APFS_FS_ONEKEY`` encrypted volumes; **back up your data
first**)::

	sudo mount -t apfs -o readwrite /dev/sdX2 /mnt/apfs

To unmount::

	sudo umount /mnt/apfs

Mount options
-------------

================  ===================================================================
vol=n             Volume number to mount. The default is volume 0.

snap=label        Volume snapshot to mount (always read-only).

tier2=path        Path to the tier 2 device. For Fusion drives only (read-only).

uid=n, gid=n      Override on-disk inode ownership data with given uid/gid.

cknodes           Verify checksums on all metadata nodes (has a performance cost).

passphrase_fd=fd  Read the volume passphrase line from file descriptor ``fd``
                  instead of prompting on ``/dev/tty`` (``mount.apfs`` option).

readwrite         Enable experimental write support on 4 KiB page/block kernels
                  (unencrypted volumes and unlocked ``APFS_FS_ONEKEY`` encrypted
                  volumes). Carries a risk of data corruption—back up first.
================  ===================================================================

Reporting bugs
==============

If you encounter a problem, inspect the kernel log first (as root)::

	dmesg | grep -i apfs

Please include the ``dmesg`` output, kernel version, architecture/page size
(``getconf PAGESIZE``), and mount command when filing an issue at
https://github.com/m1m1k4tz/linux-apfs-rw-crypto/issues.

Credits
=======

Based on ``linux-apfs-rw`` (https://github.com/eafer/linux-apfs-rw), originally
written by Ernesto A. Fernández <ernesto@corellium.com>, with contributions from
Gabriel Krisman Bertazi <krisman@collabora.com>, Arnaud Ferraris
<arnaud.ferraris@collabora.com>, and Stan Skowronek
<skylark@disorder.metrascale.com>. For attribution details see the historical
git tree at https://github.com/eafer/linux-apfs.git.

Work was first based on reverse engineering done by others [1]_ [2]_, and later
on the (very incomplete) official specification [3]_. Some parts of the code
imitate the ext2 module, and to a lesser degree xfs, udf, gfs2 and hfsplus.

.. [1] Hansen, K.H., Toolan, F., Decoding the APFS file system, Digital
   Investigation (2017), https://dx.doi.org/10.1016/j.diin.2017.07.003
.. [2] https://github.com/sgan81/apfs-fuse
.. [3] https://developer.apple.com/support/apple-file-system/Apple-File-System-Reference.pdf
