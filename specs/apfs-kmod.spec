# specs/apfs-kmod.spec — Fedora Silverblue akmod package for linux-apfs-rw-crypto
%{!?buildforkernels:%global buildforkernels akmod}
%global debug_package %{nil}
# Prevent Fedora userspace hardened CFLAGS/LDFLAGS from leaking into kbuild.
%undefine _auto_set_build_flags

%global kmodname apfs
%global AkmodsBuildRequires %{_bindir}/kmodtool, elfutils-libelf-devel

Name:           %{kmodname}-kmod
Version:        0.3.22
Release:        1%{?dist}
Summary:        Linux APFS kernel module with keyring XTS-AES decryption support
License:        GPL-2.0-only
URL:            https://github.com/m1m1k4tz/linux-apfs-rw-crypto
Source0:        linux-apfs-rw-crypto-%{version}.tar.gz

BuildRequires:  %{AkmodsBuildRequires}
BuildRequires:  gcc
BuildRequires:  make
# During COPR akmod builds (when kernels is unset), pull kernel-devel so %%check
# compile-tests apfs.ko against the latest Fedora kernel in the buildroot.
%{!?kernels:BuildRequires: kernel-devel}

%{expand:%(kmodtool --target %{_target_cpu} --kmodname %{kmodname} %{?buildforkernels:--%{buildforkernels}} %{?kernels:--for-kernels "%{?kernels}"} 2>/dev/null)}

%description
Out-of-tree Linux APFS kernel module (linux-apfs-rw-crypto) with
hardware-accelerated xts(aes) decryption for encrypted APFS metadata and
file data, reading the volume encryption key (VEK) from the Linux kernel
keyring via request_key(). Packaged as an akmod for automatic kernel
rebuilds on Fedora and Fedora Silverblue.

%prep
%{?kmodtool_check}
kmodtool --target %{_target_cpu} --kmodname %{kmodname} %{?buildforkernels:--%{buildforkernels}} %{?kernels:--for-kernels "%{?kernels}"} 2>/dev/null || :
%setup -q -c -T -a 0

# Generate version.h cleanly for source tarball builds without .git metadata.
printf '#define GIT_COMMIT\t"%s"\n' "%{version}" > linux-apfs-rw-crypto-%{version}/version.h

for kernel_version in %{?kernel_versions}; do
  cp -a linux-apfs-rw-crypto-%{version} "_kmod_build_${kernel_version%%___*}"
done

%build
for kernel_version in %{?kernel_versions}; do
  make %{?_smp_mflags} -C "${kernel_version##*___}" M="${PWD}/_kmod_build_${kernel_version%%___*}" modules
done

%install
for kernel_version in %{?kernel_versions}; do
  install -D -m 0755 "_kmod_build_${kernel_version%%___*}/apfs.ko" \
    "%{buildroot}%{kmodinstdir_prefix}/${kernel_version%%___*}/%{kmodinstdir_postfix}/apfs.ko"
done
%{?akmod_install}

%check
%if "%{?kernels}" == ""
kdir="$(ls -d %{_usrsrc}/kernels/*/ 2>/dev/null | sort -V | tail -n 1)"
if [ -z "${kdir}" ]; then
  echo "Error: no kernel-devel headers found under %{_usrsrc}/kernels" >&2
  exit 1
fi
echo "Compile-testing apfs.ko against ${kdir}"
make %{?_smp_mflags} -C "${kdir}" M="${PWD}/linux-apfs-rw-crypto-%{version}" modules
%endif

%changelog
* Sat Dec 19 2026 m1m1k4tz <m1m1k4tz@users.noreply.github.com> - 0.3.22-1
- Merge keyring-split XTS-AES metadata and file decryption into linux-apfs-rw
- Add version.h generation and %%check kernel compile verification for COPR akmod builds
