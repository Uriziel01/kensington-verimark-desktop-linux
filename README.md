# Kensington VeriMark Desktop on Linux

Experimental native Linux support for the Kensington VeriMark Desktop
fingerprint reader (`047d:00f2`, K62330WW). This repository preserves the
working implementation so it can be rebuilt after a reinstall without
repeating the reverse-engineering work.

Tested on Bazzite with the packaged `fprintd`. The implementation provides:

- sensor-side enrollment, verification, identification, and non-match;
- login, unlock, and `sudo` through `pam_fprintd`, with password fallback;
- cancellation, disconnect, reconnect, and persistent pairing recovery;
- the white waiting LED and exact Windows rejection LED event 5;
- continued browser FIDO2/WebAuthn operation on kernel-owned HID interface 0.

This is experimental hardware support. Read the commands before running them.
Pairing replaces the reader's current host pairing and may require reenrolling
fingerprints. No firmware-update, storage-format, ownership-reset, or automatic
template-deletion operation is included.

## Never publish private state

The repository intentionally excludes raw PCAPs, Windows binaries, device
serials, pairing keys, certificates, enrollment records, and build trees.
Never commit `/var/lib/fprint`, a `pairing.bin`,
`libfprint-persistent.bin`, or any capture. The ignore rules are defense in
depth, not permission to put secrets in the working tree.

For the easiest recovery, separately back up `/var/lib/fprint` to encrypted
offline storage. That private backup must not be pushed to GitHub. If it is
lost, the code remains recoverable but the reader must be paired and enrolled
again.

## Before reinstalling the machine

The GitHub repository is enough to rebuild the driver, but it cannot safely
store the reader's pairing key or your local fprintd enrollment. Put that
state on an encrypted external drive before wiping the machine:

```bash
sudo tar --acls --xattrs --selinux --numeric-owner \
  -C / -cpf /run/media/$USER/ENCRYPTED_DRIVE/verimark-private-state.tar \
  var/lib/fprint
```

Replace `ENCRYPTED_DRIVE` with the actual mounted volume. Check that the
archive exists, then unmount the drive normally. Treat the archive like a
password database: anyone who gets it also gets the private host-pairing key.

If there is no backup, the software can still be restored. You will simply
need to pair the reader again and enroll a finger again.

## Fresh installation on Bazzite

You need Git, Distrobox, Podman, Python 3, and an internet connection. Bazzite
normally includes the container tools. `tcpdump` is needed only when creating
a new pairing instead of restoring one.

Clone the project and enter it:

```bash
git clone https://github.com/Uriziel01/kensington-verimark-desktop-linux.git
cd kensington-verimark-desktop-linux
```

Keep the reader connected directly to the computer while installing. Close
fingerprint settings and other programs that may be talking to it.

### 1. Build the driver

Reproduce the exact patched source and build it:

```bash
tools/prepare_verimark_source.sh
tools/build_verimark_libfprint.sh
```

The first command clones the pinned `synaTudorMiS` revision and applies the
checksummed patch. The second creates or reuses a dedicated Fedora container,
installs its build dependencies, builds libfprint, and runs the focused
Kensington test. Both commands are safe to run again after an interrupted
build.

### 2. Restore or create pairing state

If you made the encrypted backup above, restore it before installing the
library:

```bash
sudo systemctl stop fprintd.service
sudo tar --acls --xattrs --selinux --numeric-owner \
  -C / -xpf /run/media/$USER/ENCRYPTED_DRIVE/verimark-private-state.tar
sudo restorecon -RF /var/lib/fprint
```

Skip the rest of this section and continue with step 3.

Without a backup, create one new Linux pairing. This replaces any Windows
pairing currently stored by the reader, so Windows Hello may need to be set up
again. First find the current USB bus:

```bash
python3 tools/verimark_probe.py
```

Start a private capture in terminal A, replacing `BUS` with that number. For
example, bus 1 means `usbmon1`:

```bash
sudo modprobe usbmon
sudo tcpdump -i usbmonBUS -w /tmp/verimark-linux-pairing.pcap
```

In terminal B:

```bash
sudo python3 tools/verimark_pair.py \
  --execute-new-pairing \
  --accept-windows-loss \
  --approval-token NEW_LINUX_PAIRING_ONCE \
  --capture-file /tmp/verimark-linux-pairing.pcap

sudo python3 tools/verimark_libfprint_pairing.py \
  --convert \
  --approval-token IMPORT_EXISTING_PAIRING_FOR_LIBFPRINT
```

Stop `tcpdump` with Ctrl-C. Keep or delete that capture privately; never
publish it. If pairing fails and leaves a `pairing.pending` file, stop and read
the detailed recovery notes instead of blindly repeating the command.
Detailed pairing constraints are in
[`docs/linux/new-linux-pairing.md`](docs/linux/new-linux-pairing.md).

### 3. Install the driver

Install the built library as a reversible fprintd service override:

```bash
sudo tools/install_verimark_fprintd.sh
```

The script verifies that fprintd loaded the expected library and discovered
the reader. It does not touch PAM yet.

### 4. Enroll a finger

```bash
fprintd-enroll -f right-index-finger
fprintd-verify -f right-index-finger
```

Follow the prompts, lifting the finger fully between scans. The verification
command should finish with `verify-match` for the enrolled finger and
`verify-no-match` for a different finger.

### 5. Enable login, unlock, and sudo

Keep the current terminal open until both fingerprint and password fallback
have been checked, then run:

```bash
sudo tools/enable_verimark_pam.sh
```

The PAM script first creates a root-only backup, removes the old presence-only
`pam_u2f` login rules if they exist, enables real fingerprint verification
through `pam_fprintd`, and leaves `pam_unix` password authentication available
as the fallback. It also works on a clean installation where PAM U2F was never
enabled. Browser FIDO2/WebAuthn remains unchanged.

Test sudo in a new terminal:

```bash
sudo -k
sudo true
```

Test the enrolled finger, then run it again and use the password fallback.
Finally lock the desktop and verify both unlock methods before rebooting.

## Ubuntu 26.04

The same steps work on Ubuntu 26.04 with these differences:

- The build needs only Git and Docker. Without distrobox,
  `tools/build_verimark_libfprint.sh` builds `packaging/ubuntu/Dockerfile`
  and compiles inside it as your own user. Set
  `VERIMARK_BUILD_BACKEND=docker` to force this on a machine that also has
  distrobox.
- The resulting library is compatible with Ubuntu's fprintd 1.94.5 and is
  installed beside, not over, the packaged `libfprint-2-2`, so apt upgrades do
  not conflict with it.
- When restoring the private backup, skip `restorecon`; Ubuntu has no SELinux.
- `tools/enable_verimark_pam.sh` uses `pam-auth-update --enable fprintd`
  instead of authselect. It backs up `/etc/pam.d/common-auth`, keeps
  `pam_unix` as the password fallback, and leaves any `pam_u2f` rules
  unchanged. `tools/disable_verimark_pam.sh` reverses it.

## After a Bazzite or fprintd update

The override under `/opt/verimark-libfprint` normally survives an update. If
fprintd stops finding the reader, return to the repository and rebuild and
reinstall it:

```bash
git pull --ff-only
tools/prepare_verimark_source.sh
tools/build_verimark_libfprint.sh
sudo tools/install_verimark_fprintd.sh
```

Do not create a new pairing or enrollment unless the existing private state
is actually missing.

## Rollback

Restore the previous PAM configuration first, then remove the custom library:

```bash
sudo tools/disable_verimark_pam.sh
sudo tools/uninstall_verimark_fprintd.sh
```

These commands leave pairing data and sensor templates in place.

## Quick troubleshooting

- `python3 tools/verimark_probe.py` should show `047d:00f2`, interface 0 owned
  by `usbhid`, and interface 1 unbound.
- If the installer says the pairing file is missing, restore the private
  backup or complete step 2; do not create an empty replacement file.
- If fprintd is stuck, close fingerprint settings, unplug and reconnect the
  reader, and run `sudo systemctl restart fprintd.service`.
- If PAM setup refuses to run, confirm that `fprintd-list "$USER"` shows an
  enrollment and, on Bazzite, that `authselect current -r` includes
  `with-fingerprint`.
- Never troubleshoot by formatting sensor storage, deleting templates, or
  detaching HID interface 0. Browser FIDO2 relies on that interface.

## Validation

Offline Python tests require no reader and use only synthetic/redacted data:

```bash
python3 -m unittest discover -s tests -v
```

The private-capture characterization test skips automatically in a public
clone. Implementation evidence and architecture are documented in
[`FINDINGS.md`](FINDINGS.md), [`PLAN.md`](PLAN.md), and [`docs/`](docs/).

## Provenance and license

The libfprint patch is based on `vojtapl/synaTudorMiS` commit
`5452637c1f67fb35b859571ffd5b594f9225d08f`. Exact patch and source-tree hashes
are recorded in [`packaging/versions.env`](packaging/versions.env). Patched
libfprint code retains its upstream LGPL-2.1-or-later licensing. Repository
automation and documentation are provided under the same terms; see
[`LICENSE`](LICENSE).
