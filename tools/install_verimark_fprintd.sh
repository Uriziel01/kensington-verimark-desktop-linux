#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "Run this installer with sudo." >&2
  exit 1
fi

project_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
build_lib="${project_root}/worktrees/synaTudorMiS-verimark/libfprint/libfprint/.build-verimark/libfprint/libfprint-2.so.2.0.0"
pairing_file=/var/lib/fprint/verimark/047d-00f2/libfprint-persistent.bin
install_dir=/opt/verimark-libfprint/lib64
dropin_dir=/etc/systemd/system/fprintd.service.d
dropin_source="${project_root}/packaging/fprintd/50-verimark-libfprint.conf"
dropin_target="${dropin_dir}/50-verimark-libfprint.conf"

if [[ ! -f ${build_lib} || ! -f ${dropin_source} ]]; then
  echo "Built library or service drop-in is missing." >&2
  exit 1
fi
if [[ ! -f ${pairing_file} ]]; then
  echo "Private pairing file is missing: ${pairing_file}" >&2
  exit 1
fi
if [[ $(stat -c %u "${pairing_file}") != 0 ||
      $(stat -c %a "${pairing_file}") != 600 ]]; then
  echo "Pairing file must be owned by root with mode 0600." >&2
  exit 1
fi
if ! readelf -d "${build_lib}" | grep -q 'Library soname: \[libfprint-2.so.2\]'; then
  echo "Built library has an unexpected SONAME." >&2
  exit 1
fi

install -d -o root -g root -m 0755 "${install_dir}" "${dropin_dir}"
install -o root -g root -m 0755 "${build_lib}" "${install_dir}/libfprint-2.so.2.0.0"
ln -sfn libfprint-2.so.2.0.0 "${install_dir}/libfprint-2.so.2"
ln -sfn libfprint-2.so.2 "${install_dir}/libfprint-2.so"
install -o root -g root -m 0644 "${dropin_source}" "${dropin_target}"

if command -v restorecon >/dev/null 2>&1; then
  restorecon -RF /opt/verimark-libfprint "${dropin_target}"
fi

systemctl daemon-reload
systemctl restart fprintd.service

service_pid=$(systemctl show --property MainPID --value fprintd.service)
if [[ -z ${service_pid} || ${service_pid} == 0 ]] ||
   ! grep -q '/opt/verimark-libfprint/lib64/libfprint-2.so.2.0.0' "/proc/${service_pid}/maps"; then
  echo "fprintd did not load the VeriMark libfprint build." >&2
  exit 1
fi

busctl call net.reactivated.Fprint /net/reactivated/Fprint/Manager \
  net.reactivated.Fprint.Manager GetDefaultDevice >/dev/null

echo "VeriMark libfprint integration installed and discovered by fprintd."
echo "PAM and login configuration were not changed."
