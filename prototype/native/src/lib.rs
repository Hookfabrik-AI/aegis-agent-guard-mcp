//! EXPERIMENTAL. Native Linux x86_64 Landlock + seccomp entrypoint.
//! No Rust package dependencies; links only the platform C runtime.
#![deny(unsafe_op_in_unsafe_fn)]
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("only native Linux x86_64 is supported");

use std::ffi::{c_int, c_long, c_uint, c_ulong};

#[repr(C)]
struct Limit {
    current: u64,
    maximum: u64,
}
#[repr(C)]
struct Filter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}
#[repr(C)]
struct Program {
    len: u16,
    filter: *const Filter,
}
unsafe extern "C" {
    fn syscall(number: c_long, ...) -> c_long;
    fn prctl(option: c_int, ...) -> c_int;
    fn setrlimit(resource: c_uint, limit: *const Limit) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn getuid() -> c_uint;
    fn geteuid() -> c_uint;
    fn getppid() -> c_int;
}
fn instruction(code: u16, jt: u8, jf: u8, k: u32) -> Filter {
    Filter { code, jt, jf, k }
}

/// Returns Landlock ABI on success, negative stage on failure.
/// Caller must be a single-threaded trusted launcher, with only controlled
/// pipes at FDs 0/1 and /dev/null at FD 2. It must never run agent code on error.
/// Any partial failure leaves restrictions in place; there is no rollback.
#[unsafe(no_mangle)]
pub extern "C" fn aegis_enter_sandbox() -> c_int {
    // SAFETY: every pointer references an initialized repr(C) object alive for
    // the call. BPF is copied by the kernel before returning. No borrowed FDs.
    unsafe {
        if getuid() == 0 || getuid() != geteuid() {
            return -1;
        }
        for (resource, value) in [
            (4, 0),                 // core
            (0, 3),                 // CPU seconds
            (9, 512 * 1024 * 1024),  // address space, not resident memory
            (1, 0),                 // file size (pipes remain usable)
        ] {
            let limit = Limit { current: value, maximum: value };
            if setrlimit(resource, &limit) != 0 {
                return -2;
            }
        }
        if prctl(38, 1 as c_ulong, 0 as c_ulong, 0 as c_ulong, 0 as c_ulong) != 0
            || prctl(4, 0 as c_ulong, 0 as c_ulong, 0 as c_ulong, 0 as c_ulong) != 0
        {
            return -3;
        }
        let abi = syscall(444, 0 as c_ulong, 0 as c_ulong, 1 as c_ulong);
        if abi < 3 {
            return -4;
        }
        // All ABI 3 filesystem rights. No allow rules means no ambient access.
        // Newer metadata/IOCTL rights are covered by the syscall allowlist
        // where applicable, rather than claiming unknown ABI rights handled.
        let rights: u64 = (1 << 15) - 1;
        let fd = syscall(444, &rights as *const u64, 8 as c_ulong, 0 as c_ulong);
        if fd < 0 {
            return -5;
        }
        let restricted = syscall(446, fd, 0 as c_ulong);
        close(fd as c_int);
        if restricted != 0 {
            return -6;
        }
        if syscall(436, 3 as c_uint, c_uint::MAX, 0 as c_uint) != 0 {
            return -7;
        }
        let limit = Limit { current: 16, maximum: 16 };
        if setrlimit(7, &limit) != 0 {
            return -8;
        }
        // Check architecture before syscall number. Unknown and x32 numbers
        // receive EACCES; non-native architectures terminate the process.
        let mut filters = vec![
            instruction(0x20, 0, 0, 4),
            instruction(0x15, 1, 0, 0xC000003E),
            instruction(0x06, 0, 0, 0x80000000),
            instruction(0x20, 0, 0, 0),
        ];
        // No new path opens or pathname stat calls, including O_PATH and
        // /proc pipe reopening. Only metadata of existing FDs remains usable.
        // Landlock remains an additional layer, not the sole open boundary.
        let allowed = [
            0, 1, 3, 5, 8, 9, 10, 11, 12, 13, 14, 15, 17, 19, 20, 28, 35, 39, 60, 98,
            102, 104, 107, 108, 131, 158, 186, 202, 228, 230, 231, 273, 318,
        ];
        for nr in allowed {
            filters.push(instruction(0x15, 0, 1, nr));
            filters.push(instruction(0x06, 0, 0, 0x7FFF0000));
        }
        filters.push(instruction(0x06, 0, 0, 0x0005000D)); // EACCES default, distinguish inherited EPERM filters
        let program = Program { len: filters.len() as u16, filter: filters.as_ptr() };
        if prctl(22, 2 as c_ulong, &program as *const Program, 0 as c_ulong, 0 as c_ulong) != 0 {
            return -9;
        }
        abi as c_int
    }
}

/// Bind this launcher to its creating supervisor thread before opening agent
/// source. If the parent already died, the PID check closes the setup race.
#[unsafe(no_mangle)]
pub extern "C" fn aegis_bind_parent(expected_pid: c_int) -> c_int {
    // SAFETY: scalar Linux prctl arguments; no pointers or shared state.
    unsafe {
        if expected_pid <= 0
            || prctl(1, 9 as c_ulong, 0 as c_ulong, 0 as c_ulong, 0 as c_ulong) != 0
            || getppid() != expected_pid
        {
            return -1;
        }
    }
    0
}
