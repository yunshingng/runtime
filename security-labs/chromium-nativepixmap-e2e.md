# Chromium NativePixmap plane-count regression CI

This workflow builds Chromium's gpu_unittests with AddressSanitizer on Ubuntu Linux.
It adds a regression test for a Linux/Ozone Renderer NativePixmap handle whose plane vector
is shorter than the declared NV12 format.

The job deliberately runs the test twice:

1. With only the regression test added, against the unmodified Chromium validation code.
   The test is expected to fail, proving the current Renderer validation accepts the mismatch.
2. After applying the validation change, the same test is expected to pass.

This is a real Chromium source build and GPU-service validation unit test. It is NOT
a hardware-backed Renderer-to-GBM-to-Ozone GPU-process E2E test: GitHub-hosted runners
do not provide a real DRM NativePixmap device. Do not interpret it as proof of the
downstream OOB read or exploitability.

Artifacts include the source revision, baseline failure, patched pass, and build log.


CI bootstrap follow-up: depot_tools is explicitly initialized before invoking fetch.
