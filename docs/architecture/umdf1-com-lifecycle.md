# UMDF 1.11 COM lifecycle boundary

The package's `synaWudfBioUsb132.dll` is not a small vendor API. The INF
declares UMDF `1.11.0` and the driver CLSID
`{96710705-B080-4B29-A3EC-B16935AE663A}`. Static inspection confirms these
exports:

```text
DllGetClassObject
Microsoft_WDF_UMDF_Version
```

`DllGetClassObject` accepts the package CLSID and the standard
`IID_IClassFactory`, constructs a normal five-method class factory, and creates
an object whose callback vtable is consistent with the UMDF1 driver-entry
lifecycle. The nearby `CBiometricDriver::OnDeviceAdd` string supports the
driver-entry interpretation. IID `{1BEC7499-8881-4F2B-B01C-A1A907304AFC}` is
confirmed as an interface queried by the created object, but its symbolic WDK
name is not claimed here because the matching authoritative old header has not
been tied to the supplied binary.

The credible minimum for a compatibility host therefore includes, at least:

* COM class-factory and reference-counting behavior;
* UMDF1 driver-entry and device-add callbacks;
* framework object and callback vtables used by the driver;
* USB target/interface/pipe objects and asynchronous I/O requests;
* device discovery, power/message-loop behavior, cancellation, and teardown.

An export-name patch or a direct call to `DllGetClassObject` is insufficient.
The current work deliberately does not implement this host. Native protocol
reuse through `synaTudorMiS` remains the preferred path, and the host is a
fallback only if a capture demonstrates an essential opaque operation that
cannot be safely reproduced. Any future GUID label must be corroborated by an
authoritative WDK header or retained as explicitly unknown.
