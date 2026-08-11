# Supplied vendor evidence

`VeriMarkDriver/` contains the supplied Kensington/Synaptics Windows package.
It is proprietary evidence, not a redistributable runtime dependency. It must
remain outside Git history and public artifacts. Its file hashes and inventory
are recorded in `evidence/manifests/input-manifest.json` and the generated
static inventory; the original files must remain byte-identical.

The package may be used for local static analysis only. Do not copy PE data,
pairing material, templates, or biometric payloads into source, fixtures,
logs, or issue reports. A future implementation must use independently
implemented Linux code and capture-confirmed behavior rather than loading the
Windows binaries.
