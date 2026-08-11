#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "Run this PAM rollback with sudo." >&2
  exit 1
fi

backup_dir=/var/lib/verimark-pam-backup
if [[ ! -f ${backup_dir}/authselect-current ||
      ! -f ${backup_dir}/sudo ||
      ! -f ${backup_dir}/kscreensaver ]]; then
  echo "The VeriMark PAM backup is missing or incomplete." >&2
  exit 1
fi

if grep -qw with-pam-u2f "${backup_dir}/authselect-current"; then
  authselect enable-feature with-pam-u2f -b
fi
cp -a "${backup_dir}/sudo" /etc/pam.d/sudo
cp -a "${backup_dir}/kscreensaver" /etc/pam.d/kscreensaver
authselect check >/dev/null

restored_dir="${backup_dir}.restored-$(date +%Y%m%d-%H%M%S)"
mv "${backup_dir}" "${restored_dir}"

echo "Original PAM U2F configuration restored."
echo "The fprintd driver, enrollments, and browser FIDO2 configuration were unchanged."
