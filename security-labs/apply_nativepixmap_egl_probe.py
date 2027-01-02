#!/usr/bin/env python3
"""Inject a focused Chromium production-path ASAN regression probe.

The test deliberately enters NativePixmapEGLBinding with NV12 plane 1 while
the supplied production NativePixmapDmaBuf owns only one plane descriptor.
"""

from pathlib import Path


def append_target(path: str, marker: str, addition: str) -> None:
    p = Path(path)
    text = p.read_text()
    if marker in text:
        raise SystemExit(f"Refusing to apply twice: {marker}")
    if "source_set(\"common\")" not in text:
        raise SystemExit(f"Unexpected Chromium BUILD.gn layout: {path}")
    import_line = 'import("//testing/test.gni")'
    if import_line not in text:
        anchor = 'import("//ui/gl/features.gni")'
        if anchor not in text:
            raise SystemExit(f"Could not find GN import anchor: {path}")
        text = text.replace(anchor, anchor + "\\n" + import_line, 1)
    p.write_text(text.rstrip() + "\\n\\n" + addition.lstrip() + "\\n")


test_source = r'''// Copyright 2027 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "ui/ozone/common/native_pixmap_egl_binding.h"

#include <fcntl.h>

#include <optional>
#include <utility>

#include "base/files/scoped_file.h"
#include "components/viz/common/resources/shared_image_format.h"
#include "testing/gtest/include/gtest/gtest.h"
#include "ui/gfx/color_space.h"
#include "ui/gfx/geometry/size.h"
#include "ui/gfx/linux/native_pixmap_dmabuf.h"
#include "ui/gfx/native_pixmap_handle.h"
#include "ui/gl/gl_bindings.h"

namespace ui {
namespace {

TEST(NativePixmapEGLBindingTest, ShortPlaneVectorReadsPastEndOnPlaneOne) {
  constexpr gfx::Size kSize(64, 64);
  gfx::NativePixmapHandle handle;
  handle.modifier = gfx::NativePixmapHandle::kNoModifier;

  base::ScopedFD fd(open("/dev/zero", O_RDONLY));
  ASSERT_TRUE(fd.is_valid());
  handle.planes.emplace_back(/*stride=*/64, /*offset=*/0,
                             /*size=*/64 * 64, std::move(fd));

  scoped_refptr<gfx::NativePixmap> pixmap(
      new gfx::NativePixmapDmaBuf(kSize, viz::MultiPlaneFormat::kNV12,
                                  std::move(handle)));
  ASSERT_TRUE(pixmap->AreDmaBufFdsValid());
  ASSERT_EQ(1u, pixmap->GetNumberOfPlanes());

  // This is the exact production consumer used for non-external-sampler
  // multiplanar SharedImages. OzoneImageGLTexturesHolder creates plane 0 and
  // plane 1 bindings for NV12; plane 1 asks the pixmap for descriptor 1.
  auto binding = NativePixmapEGLBinding::Create(
      pixmap, viz::MultiPlaneFormat::kNV12, std::optional<int>(1), kSize,
      gfx::ColorSpace(), GL_TEXTURE_2D, /*texture_id=*/1);
  EXPECT_FALSE(binding);
}

}  // namespace
}  // namespace ui
'''

test_path = Path("ui/ozone/common/native_pixmap_egl_binding_unittest.cc")
if test_path.exists():
    raise SystemExit(f"Refusing to overwrite existing file: {test_path}")
test_path.write_text(test_source)

append_target(
    "ui/ozone/common/BUILD.gn",
    'test("native_pixmap_egl_binding_unittest")',
    r'''
test("native_pixmap_egl_binding_unittest") {
  sources = [ "native_pixmap_egl_binding_unittest.cc" ]

  deps = [
    ":common",
    "//base",
    "//base/test:run_all_unittests",
    "//components/viz/common/resources:shared_image_format",
    "//testing/gtest",
    "//ui/gfx",
    "//ui/gfx/linux:drm",
    "//ui/gl",
  ]
}
''',
)

print("Injected NativePixmapEGLBinding production-path ASAN test.")
