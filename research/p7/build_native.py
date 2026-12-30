#!/usr/bin/env python3
"""Local build with the existing compiler; never installs anything.
P6 reuses the unchanged P4 signing library (built by research/p4/build_native.py)."""
import subprocess
from pathlib import Path

BASE = Path(__file__).resolve().parent


def main():
    flags = ['cc', '-O2', '-Wall', '-Wextra', '-Werror', str(BASE / 'native/testbox.c'),
             '-o', str(BASE / 'native/testbox')]
    # The binary is executed from a read-only bind mount inside the sandbox; static if libc allows.
    if subprocess.run(flags + ['-static'], stderr=subprocess.DEVNULL).returncode:
        subprocess.run(flags, check=True)
    signing = BASE.parent / 'p4/native/libp4_signing.so'
    if not signing.is_file():
        raise SystemExit('missing ' + str(signing) + ': run research/p4/build_native.py first')


if __name__ == '__main__':
    main()
