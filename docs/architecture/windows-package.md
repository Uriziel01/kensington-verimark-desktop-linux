# Windows package inventory

The reproducible inventory is generated with:

```text
python3 tools/pe_inventory.py VeriMarkDriver \
  --inf VeriMarkDriver/synawudfbiousb.inf \
  --output evidence/manifests/windows-driver.json
```

The committed report contains hashes, PE metadata, imports, exports, selected
version/PDB metadata, and parsed INF bindings. It does not contain disassembly
or arbitrary string dumps. Re-run it after restoring the supplied package and
compare the resulting JSON before using the package for further analysis.

Confirmed inventory facts from the supplied package:

| Item | Result |
| --- | --- |
| Driver version | `6.0.9.1132`, `2020-12-15` in the INF/package metadata |
| Kensington binding | `USB\\VID_047D&PID_00F2&MI_01` |
| Other binding | `USB\\VID_06CB&PID_00DE&MI_01` |
| UMDF | `1.11.0` |
| Driver CLSID | `{96710705-B080-4B29-A3EC-B16935AE663A}` |
| Main DLL exports | `DllGetClassObject`, `Microsoft_WDF_UMDF_Version` |
| WinBio adapter exports | `WbioQueryEngineInterface`, `WbioQuerySensorInterface`, `WbioQueryStorageInterface` |
| Main sensor binary | `synaWudfBioUsb132.dll`, x86-64 |
| Adapter binary | `synaFpAdapter132.dll`, x86-64 |
| Management UI | `KensingtonFingerprintApplication.exe`, i386/.NET |

The INF and static analysis establish that the biometric driver is bound to the
physical composite interface `MI_01`; they do not prove the exact runtime
request values or whether the optional HID event branch runs on this product.
