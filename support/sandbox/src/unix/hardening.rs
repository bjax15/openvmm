// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Small `prctl` knobs that shrink a sandbox's blast radius.

use crate::unix::SyscallResult;
use std::io;

/// `PR_SET_SECUREBITS` — not always exported by `libc`, so pinned here. See
/// `include/uapi/linux/prctl.h`.
const PR_SET_SECUREBITS: libc::c_int = 28;

// Securebit flags
//
// For every dimension we set both the behavior bit and its `_LOCKED` partner:
// the behavior bit changes policy now, the locked bit prevents any later code
// (even a UID-0 worker) from clearing it.
const SECBIT_NOROOT: libc::c_ulong = 1 << 0;
const SECBIT_NOROOT_LOCKED: libc::c_ulong = 1 << 1;
const SECBIT_NO_SETUID_FIXUP: libc::c_ulong = 1 << 2;
const SECBIT_NO_SETUID_FIXUP_LOCKED: libc::c_ulong = 1 << 3;
const SECBIT_NO_CAP_AMBIENT_RAISE: libc::c_ulong = 1 << 6;
const SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED: libc::c_ulong = 1 << 7;

/// Clear the "dumpable" flag (`PR_SET_DUMPABLE = 0`).
///
/// A non-dumpable process produces no core dump (so guest memory cannot spill
/// to disk on a crash) and cannot be `ptrace`-attached or have its
/// `/proc/<pid>/mem` opened by another process of the same UID — the R-S6
/// lateral-movement defense.
pub fn set_dumpable_off() -> io::Result<()> {
    // SAFETY: prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) affects only the calling
    // process and takes no pointer arguments.
    unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) }.syscall_result()?;
    Ok(())
}

/// Request `SIGKILL` when the parent process dies
/// (`PR_SET_PDEATHSIG = SIGKILL`).
///
/// Ensures a sandbox cannot outlive the parent process that confines and
/// supervises it. This must be set *after* any credential change,
/// because changing the real/effective UID clears a pending pdeathsig.
pub fn set_pdeathsig_kill() -> io::Result<()> {
    // SAFETY: prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) affects only the
    // calling process and takes no pointer arguments.
    unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) }.syscall_result()?;
    Ok(())
}

/// Lock securebits so sandbox cannot re-acquire root-like authority across an
/// `execve`.
///
/// Sets `SECBIT_NOROOT`, `SECBIT_NO_SETUID_FIXUP`, and
/// `SECBIT_NO_CAP_AMBIENT_RAISE`, each with its `_LOCKED` partner. Without the
/// locked bits, a UID-0 worker regains capabilities across `execve`.
///
/// This requires `CAP_SETPCAP`, so it must run *before* the capability drop.
/// Callers treat it as opportunistic hardening — a failure degrades rather
/// than aborts.
pub fn lock_securebits() -> io::Result<()> {
    let bits = SECBIT_NOROOT
        | SECBIT_NOROOT_LOCKED
        | SECBIT_NO_SETUID_FIXUP
        | SECBIT_NO_SETUID_FIXUP_LOCKED
        | SECBIT_NO_CAP_AMBIENT_RAISE
        | SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED;
    // SAFETY: prctl(PR_SET_SECUREBITS, bits, 0, 0, 0) affects only the calling
    // process and takes no pointer arguments.
    unsafe { libc::prctl(PR_SET_SECUREBITS, bits, 0, 0, 0) }.syscall_result()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

}
