# Bazzite fprintd integration

The host uses packaged `fprintd` with a reversible custom-libfprint override.
The installer copies the verified library to `/opt/verimark-libfprint` and
adds only `/etc/systemd/system/fprintd.service.d/50-verimark-libfprint.conf`.
It does not replace an RPM, create an rpm-ostree deployment, enable PAM, or
change login, sudo, polkit, lock-screen, or SDDM configuration.

Install and confirm that fprintd discovers the reader:

```text
sudo tools/install_verimark_fprintd.sh
```

The service-only environment points the driver at the existing root-owned,
mode-`0600` pairing state. The driver rejects relative, symlinked, incorrectly
owned, or broadly readable pairing files.

After installation, one normal fprintd enrollment associates a sensor print
with the local user:

```text
fprintd-enroll -f right-index-finger
```

## Live result

The installer completed on Bazzite and confirmed discovery at
`/net/reactivated/Fprint/Device/0`. The standard fprintd enrollment then
reported seven passed stages, one retry scan, and `enroll-completed` for the
right index finger. The reader is therefore installed and enrolled through
the system fprintd stack; no additional private smoke test is required.

Rollback restores the packaged libfprint immediately while preserving pairing
state and sensor templates:

```text
sudo tools/uninstall_verimark_fprintd.sh
```

Fingerprint PAM remains an explicit later opt-in after fprintd works; password
authentication must remain available.

## Login, unlock, and sudo authentication

The host's `local` authselect profile already enables `with-fingerprint`, but
it also enables `with-pam-u2f`. In addition, local `sudo` and `kscreensaver`
PAM files contain explicit `pam_u2f` presence-only rules before their standard
authentication stacks. Those earlier rules explain why touching the reader
was accepted without a fingerprint match.

After a user has enrolled through fprintd, enable real fingerprint PAM with:

```text
sudo tools/enable_verimark_pam.sh
```

The script verifies the enrollment, backs up the unmanaged PAM files under
`/var/lib/verimark-pam-backup`, disables only authselect's `with-pam-u2f`
feature, removes only the two explicit active `pam_u2f` rules, and validates
the resulting stack. `pam_fprintd` remains sufficient and `pam_unix` remains
after it, so fingerprint success authenticates while a fingerprint failure or
unavailable reader falls through to the account password. KDE's dedicated
`kde-fingerprint` and password stacks remain intact for login and unlock.

This change does not disable the reader's HID/FIDO interface or browser
WebAuthn/passkeys. It removes FIDO presence only from PAM authentication.

Restore the exact previous PAM files and authselect feature with:

```text
sudo tools/disable_verimark_pam.sh
```
