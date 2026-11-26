# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Runs a ThreadSanitizer binary. On Linux kernels with more address-space
randomization than the sanitizer's runtime expects (Ubuntu 24.04's default
vm.mmap_rnd_bits), it stops at start with "unexpected memory mapping": run it
again with randomization off for that process (setarch -R), and skip the test,
with the reason, if that isn't possible or isn't permitted here (a container
refusing personality(2))."""

import platform
import shutil
import subprocess
import unittest

MAPPING = "ThreadSanitizer: unexpected memory mapping"


def run(test: unittest.TestCase, argv, **kw) -> subprocess.CompletedProcess:
    kw.setdefault("capture_output", True)
    kw.setdefault("text", True)
    r = subprocess.run(argv, **kw)
    if MAPPING not in (r.stderr or "") + (r.stdout or ""):
        return r
    setarch = shutil.which("setarch")
    if setarch and platform.system() == "Linux":
        r2 = subprocess.run([setarch, platform.machine(), "-R", *argv], **kw)
        out = (r2.stderr or "") + (r2.stdout or "")
        if "failed to set personality" in out:
            # A container that refuses personality(2) (EPERM): TSan already failed without it.
            test.skipTest("ThreadSanitizer can't map its memory on this kernel, and setarch -R isn't "
                          "permitted here: " + out.strip().splitlines()[0])
        if MAPPING not in out:
            return r2
    test.skipTest("ThreadSanitizer can't map its memory on this kernel (setarch -R unavailable or not enough)")
