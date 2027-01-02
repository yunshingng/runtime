# Chromium NativePixmap EGL plane-count ASAN probe

This workflow attempts to compile a focused Chromium unit test under AddressSanitizer.

The injected test constructs Chromium's production `gfx::NativePixmapDmaBuf`
with a two-plane NV12 format but only one `NativePixmapHandle::planes` entry,
then invokes the production `ui::NativePixmapEGLBinding::Create()` consumer
for plane index 1. The expected sanitizer finding is an out-of-bounds read in
the production pixmap plane getter before EGL import is attempted.

This is stronger than a standalone model: the test executes Chromium's actual
`NativePixmapEGLBinding` and `NativePixmapDmaBuf` implementations. It is still
**not** a complete compromised-Renderer-to-GPU-process reproduction:
- It does not send the malformed handle through SharedImage Mojo IPC.
- It does not construct a real `GbmPixmap` using an actual GBM/minigbm device.
- It does not demonstrate information disclosure, controlled memory corruption,
  code execution, or exploitability.

The separate source review traces the missing Renderer validation through the
SharedImage and GBM code. The run should be treated as confirmation of the
production EGL consumer's OOB read only if the ASAN log contains a real
`heap-buffer-overflow` stack trace from the Chromium test binary.

Workflow link:
https://github.com/yunshingng/runtime/actions/workflows/chromium-nativepixmap-e2e.yml

