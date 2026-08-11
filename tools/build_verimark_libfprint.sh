#!/usr/bin/env bash
set -euo pipefail

project_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=../packaging/versions.env
source "${project_root}/packaging/versions.env"

container_name=${VERIMARK_BUILD_CONTAINER_OVERRIDE:-${VERIMARK_BUILD_CONTAINER}}
source_dir="${project_root}/worktrees/synaTudorMiS-verimark/libfprint/libfprint"
build_dir="${source_dir}/.build-verimark"
packages=(
  gcc
  gcc-c++
  glib2-devel
  libgusb-devel
  meson
  ninja-build
  openssl-devel
)

if ! command -v distrobox >/dev/null 2>&1; then
  echo "distrobox is required for the reproducible Bazzite build." >&2
  exit 1
fi
"${project_root}/tools/prepare_verimark_source.sh"

if ! distrobox list --no-color 2>/dev/null |
     awk -F '|' 'NR > 1 {gsub(/^[ \t]+|[ \t]+$/, "", $2); print $2}' |
     grep -Fxq "${container_name}"; then
  distrobox create --yes --name "${container_name}" \
    --image "${VERIMARK_BUILD_IMAGE}" \
    --additional-packages "${packages[*]}"
fi

# Keep this idempotent so an older existing build container is also repaired.
distrobox enter "${container_name}" -- sudo dnf install -y "${packages[@]}"

if [[ -f ${build_dir}/build.ninja ]]; then
  distrobox enter "${container_name}" -- meson setup --reconfigure \
    "${build_dir}" "${source_dir}" \
    -Ddrivers=synatlsmoc \
    -Dgtk-examples=false \
    -Ddoc=false \
    -Dintrospection=false \
    -Dinstalled-tests=false
else
  distrobox enter "${container_name}" -- meson setup \
    "${build_dir}" "${source_dir}" \
    -Ddrivers=synatlsmoc \
    -Dgtk-examples=false \
    -Ddoc=false \
    -Dintrospection=false \
    -Dinstalled-tests=false
fi

distrobox enter "${container_name}" -- ninja -C "${build_dir}"
distrobox enter "${container_name}" -- meson test -C "${build_dir}" \
  synatlsmoc-kensington --print-errorlogs

library="${build_dir}/libfprint/libfprint-2.so.2.0.0"
if [[ ! -f ${library} ]]; then
  echo "Build completed without the expected libfprint library." >&2
  exit 1
fi
echo "VeriMark libfprint built and tested: ${library}"
echo "Next: restore/create private pairing state, then run sudo tools/install_verimark_fprintd.sh"
