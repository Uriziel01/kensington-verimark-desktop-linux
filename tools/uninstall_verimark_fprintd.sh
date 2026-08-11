#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "Run this rollback with sudo." >&2
  exit 1
fi

systemctl stop fprintd.service || true
rm -f /etc/systemd/system/fprintd.service.d/50-verimark-libfprint.conf
rm -f /opt/verimark-libfprint/lib64/libfprint-2.so
rm -f /opt/verimark-libfprint/lib64/libfprint-2.so.2
rm -f /opt/verimark-libfprint/lib64/libfprint-2.so.2.0.0
rmdir /opt/verimark-libfprint/lib64 2>/dev/null || true
rmdir /opt/verimark-libfprint 2>/dev/null || true
rmdir /etc/systemd/system/fprintd.service.d 2>/dev/null || true
systemctl daemon-reload
systemctl restart fprintd.service

echo "VeriMark libfprint override removed; packaged fprintd/libfprint restored."
echo "Pairing data, sensor templates, and PAM configuration were left unchanged."
