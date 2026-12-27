"""Build script for OrderSketch AgentGuard v0.3.0.

Compiles native/ordersketch_native.cpp into a platform-native shared library
loaded via ctypes on Linux, macOS (Intel & Apple Silicon), and Windows.
"""
from __future__ import annotations

import sys
from setuptools import Extension, setup
from setuptools.command.build_ext import build_ext


class BuildSharedCABI(build_ext):
    """Build native/ordersketch_native.cpp as a plain C-ABI shared library."""

    def get_export_symbols(self, ext):
        # C-ABI symbols are exported via OS_API; do not expect PyInit_*
        return []

    def build_extensions(self):
        ct = self.compiler.compiler_type
        for ext in self.extensions:
            if ct == "msvc":
                ext.extra_compile_args = ["/O2", "/std:c++20"]
            else:
                ext.extra_compile_args = ["-O3", "-std=c++20", "-fvisibility=hidden"]
                if sys.platform == "darwin":
                    ext.extra_link_args = ["-Wl,-undefined,dynamic_lookup"]
        super().build_extensions()


setup(
    py_modules=["ordersketch_client"],
    ext_modules=[
        Extension(
            name="_ordersketch_native",
            sources=["native/ordersketch_native.cpp"],
            language="c++",
        )
    ],
    cmdclass={"build_ext": BuildSharedCABI},
)
