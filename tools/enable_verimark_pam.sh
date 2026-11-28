#!/usr/bin/env bash
set -Eeuo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "Run this PAM installer with sudo." >&2
  exit 1
fi

login_user=${SUDO_USER:-}
backup_dir=/var/lib/verimark-pam-backup

if [[ -z ${login_user} || ${login_user} == root ]]; then
  echo "Run this command from the enrolled desktop user with sudo." >&2
  exit 1
fi
if [[ -e ${backup_dir} ]]; then
  echo "PAM backup already exists at ${backup_dir}; refusing to overwrite it." >&2
  exit 1
fi
if ! fprintd-list "${login_user}" >/dev/null; then
  echo "No fprintd enrollment is available for ${login_user}." >&2
  exit 1
fi

if ! command -v authselect >/dev/null 2>&1 &&
   command -v pam-auth-update >/dev/null 2>&1; then
  if [[ ! -f /usr/share/pam-configs/fprintd ]]; then
    echo "libpam-fprintd is not installed." >&2
    exit 1
  fi
  install -d -o root -g root -m 0700 "${backup_dir}"
  cp -a /etc/pam.d/common-auth "${backup_dir}/common-auth"
  touch "${backup_dir}/pam-auth-update"
  restore_common_auth()
  {
    status=$?
    trap - ERR
    set +e
    pam-auth-update --disable fprintd
    cp -a "${backup_dir}/common-auth" /etc/pam.d/common-auth
    echo "PAM update failed; the original common-auth was restored." >&2
    exit "${status}"
  }
  trap restore_common_auth ERR
  pam-auth-update --enable fprintd
  grep -Eq '^[[:space:]]*auth[[:space:]].*pam_fprintd\.so' /etc/pam.d/common-auth
  grep -Eq '^[[:space:]]*auth[[:space:]].*pam_unix\.so' /etc/pam.d/common-auth
  trap - ERR
  echo "Real fingerprint verification is enabled for PAM (common-auth)."
  echo "Password authentication remains enabled as fallback."
  echo "Existing PAM U2F rules were left unchanged."
  exit 0
fi

if ! authselect current -r | grep -qw with-fingerprint; then
  echo "The active authselect profile does not enable fingerprint authentication." >&2
  exit 1
fi

pam_u2f_was_enabled=false
if authselect current -r | grep -qw with-pam-u2f; then
  pam_u2f_was_enabled=true
fi

install -d -o root -g root -m 0700 "${backup_dir}"
cp -a /etc/pam.d/sudo "${backup_dir}/sudo"
cp -a /etc/pam.d/kscreensaver "${backup_dir}/kscreensaver"
authselect current -r >"${backup_dir}/authselect-current"

rollback_on_error()
{
  status=$?
  trap - ERR
  set +e
  if [[ ${pam_u2f_was_enabled} == true ]]; then
    authselect enable-feature with-pam-u2f >/dev/null 2>&1
  fi
  cp -a "${backup_dir}/sudo" /etc/pam.d/sudo
  cp -a "${backup_dir}/kscreensaver" /etc/pam.d/kscreensaver
  authselect check >/dev/null 2>&1
  echo "PAM update failed; the original FIDO/PAM configuration was restored." >&2
  exit "${status}"
}
trap rollback_on_error ERR

if [[ ${pam_u2f_was_enabled} == true ]]; then
  authselect disable-feature with-pam-u2f -b
fi
sed -i '/^[[:space:]]*auth[[:space:]].*pam_u2f\.so/d' /etc/pam.d/sudo
sed -i '/^[[:space:]]*auth[[:space:]].*pam_u2f\.so/d' /etc/pam.d/kscreensaver

authselect check >/dev/null
grep -q 'pam_fprintd\.so' /etc/pam.d/system-auth
grep -q 'pam_unix\.so' /etc/pam.d/system-auth
grep -q 'pam_fprintd\.so' /etc/pam.d/fingerprint-auth
if grep -Eq '^[[:space:]]*auth[[:space:]].*pam_u2f\.so' \
     /etc/authselect/system-auth /etc/authselect/password-auth \
     /etc/pam.d/sudo /etc/pam.d/kscreensaver; then
  echo "An active PAM U2F rule remains after the update." >&2
  false
fi

trap - ERR
echo "Real fingerprint verification is enabled for PAM."
echo "Password authentication remains enabled as fallback."
if [[ ${pam_u2f_was_enabled} == true ]]; then
  echo "PAM U2F presence authentication was removed; browser FIDO2 is unchanged."
else
  echo "No authselect PAM U2F feature was active; browser FIDO2 is unchanged."
fi
