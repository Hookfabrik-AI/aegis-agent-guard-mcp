"""Trusted Python binding to the Rust enforcement boundary; no fallback."""
import ctypes
import os
from pathlib import Path
import platform


def load_native():
    library = Path(__file__).resolve().parent.parent / 'native/target/release/libaegis_guard_sandbox.so'
    return ctypes.CDLL(str(library), use_errno=True)


def bind_parent(expected_pid):
    native = load_native()
    native.aegis_bind_parent.argtypes = [ctypes.c_int]
    native.aegis_bind_parent.restype = ctypes.c_int
    if native.aegis_bind_parent(expected_pid) != 0:
        raise RuntimeError('supervisor parent binding failed')


def constrain():
    if platform.machine() != 'x86_64' or os.getuid() == 0 or os.geteuid() != os.getuid():
        raise RuntimeError('requires unprivileged native x86_64 Linux')
    if len(os.listdir('/proc/self/task')) != 1:
        raise RuntimeError('sandbox launcher must be single threaded')
    # Capability-bearing callers are out of scope, reject rather than relying
    # on no_new_privs to remove capabilities that already existed.
    status = Path('/proc/self/status').read_text()
    for line in status.splitlines():
        if line.startswith(('CapPrm:', 'CapEff:', 'CapInh:', 'CapAmb:')) and int(line.split()[1], 16):
            raise RuntimeError('capability-bearing launcher refused')
    native = load_native()
    native.aegis_enter_sandbox.argtypes = []
    native.aegis_enter_sandbox.restype = ctypes.c_int
    abi = native.aegis_enter_sandbox()
    if abi < 3:
        raise RuntimeError('native enforcement failed at stage ' + str(abi))
    return {'mode': 'landlock3+seccomp-native-v1', 'landlock_abi': abi,
            'no_new_privs': True, 'network': 'DENIED_ALL', 'subprocess': 'DENIED_ALL'}
