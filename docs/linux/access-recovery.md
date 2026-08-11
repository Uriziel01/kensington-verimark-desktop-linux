# Linux access and recovery notes

The current prototype installs no service, package, or udev rule. The
descriptor probe reads sysfs; its optional access check claims and releases
physical interface 1 without detaching any kernel driver.

Before a future live test:

1. Confirm interface 0 is bound to `usbhid` and interface 1 is unbound with
   `python3 tools/verimark_probe.py`.
2. Keep browsers and fingerprint services from competing for interface 1.
   Do not unbind or detach interface 0.
3. Start a private usbmon capture if permissions permit.
4. Stop immediately on an endpoint mismatch, stall, timeout, or disconnect.

If a process exits while interface 1 is claimed, closing its libusb handle
releases the claim. If device access still appears stuck, stop that process
and physically unplug/replug the reader. Re-run the descriptor probe and
confirm `usbhid` owns interface 0 before testing FIDO in a browser.

The draft udev rule beside this document is not installed. It grants user
access to the composite USB device, so the transport's hard interface-1 guard
remains necessary even after packaging.
