// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! User namespaces (`CLONE_NEWUSER`).

use crate::unix::SyscallResult;
use std::io;
#[cfg(test)]
use std::path::PathBuf;

/// Enter a new user namespace via `unshare(CLONE_NEWUSER)`.
///
/// After this call, the process is in a new user namespace where it has all
/// capabilities (within that namespace). The UID/GID mappings start empty
/// and must be written to `/proc/<pid>/uid_map` and `/proc/<pid>/gid_map`
/// before many operations will work correctly.
///
/// Note: In the pre-exec context, the kernel will automatically set up a
/// minimal mapping (the exec'd process sees uid 65534/nobody unless mappings
/// are written by the parent before exec).
pub fn enter_user_namespace() -> io::Result<()> {
    // SAFETY: unshare(CLONE_NEWUSER) only affects the calling thread and
    // requires no pointer arguments.
    unsafe { libc::unshare(libc::CLONE_NEWUSER) }.syscall_result()?;
    Ok(())
}

/// Write a UID mapping for the given process's user namespace.
///
/// Maps `inner_uid` inside the namespace to `outer_uid` outside it. This can
/// be called by the process itself (self-mapping) or by the parent.
pub fn write_uid_map(pid: u32, inner_uid: u32, outer_uid: u32) -> io::Result<()> {
    let mapping = format!("{inner_uid} {outer_uid} 1\n");
    fs_err::write(format!("/proc/{pid}/uid_map"), mapping)
}

/// Write a GID mapping for the given process's user namespace.
///
/// Must first write "deny" to `/proc/<pid>/setgroups` before writing gid_map
/// (kernel requirement for unprivileged user namespaces).
pub fn write_gid_map(pid: u32, inner_gid: u32, outer_gid: u32) -> io::Result<()> {
    fs_err::write(format!("/proc/{pid}/setgroups"), "deny\n")?;
    let mapping = format!("{inner_gid} {outer_gid} 1\n");
    fs_err::write(format!("/proc/{pid}/gid_map"), mapping)
}

/// Set up a user namespace with self-mapping in a single call.
///
/// This is the simple approach: the child process does everything itself
/// without needing synchronization with the parent. It:
///
/// 1. Saves the current uid/gid.
/// 2. Calls `unshare(CLONE_NEWUSER)`.
/// 3. Maps uid 0 (inside) → original uid (outside).
/// 4. Maps gid 0 (inside) → original gid (outside).
///
/// Limitation: can only map a single UID/GID (the caller's own). For
/// multi-range mappings, the parent must write the maps instead.
pub fn enter_user_namespace_with_self_mapping() -> io::Result<()> {
    // SAFETY: getuid()/getgid() are always-safe read-only queries.
    let original_uid = unsafe { libc::getuid() };
    // SAFETY: See above.
    let original_gid = unsafe { libc::getgid() };

    enter_user_namespace()?;

    let pid = std::process::id();
    write_uid_map(pid, 0, original_uid)?;
    write_gid_map(pid, 0, original_gid)?;

    Ok(())
}

/// Check whether the current process is in a non-initial user namespace.
///
/// Compares the namespace link at `/proc/self/ns/user` to `/proc/1/ns/user`,
/// falling back to inspecting `/proc/self/uid_map` when the pid-1 comparison
/// isn't usable (e.g., we are pid 1 in a pid namespace, or we lack permission
/// to read pid 1's namespace).
#[cfg(test)]
pub fn in_user_namespace() -> io::Result<bool> {
    let self_ns: PathBuf = fs_err::read_link("/proc/self/ns/user")?;

    // If we are PID 1 (inside a PID namespace), /proc/1/ns/user refers to
    // ourselves, making the comparison useless. Use the uid_map fallback
    // directly in that case.
    // SAFETY: getpid() is an always-safe read-only query.
    let is_pid_1 = unsafe { libc::getpid() } == 1;

    if !is_pid_1 {
        if let Ok(init_ns) = fs_err::read_link("/proc/1/ns/user") {
            return Ok(self_ns != init_ns);
        }
    }

    // If uid_map shows "0 0 4294967295" (full identity mapping), we're
    // likely in the init namespace. Any other mapping means we're nested.
    let uid_map = fs_err::read_to_string("/proc/self/uid_map")?;
    let in_init = uid_map.split_whitespace().collect::<Vec<_>>() == ["0", "0", "4294967295"];
    Ok(!in_init)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use test_with_tracing::test;

    #[test]
    fn not_in_user_namespace_by_default() {
        let in_ns = in_user_namespace().expect("failed to check user namespace");
        assert!(
            !in_ns,
            "test runner unexpectedly in a non-init user namespace"
        );
    }

    #[test]
    fn enter_user_namespace_via_unshare_command() {
        // Use the `unshare` command since it forks a single-threaded child
        // (the Rust test harness is multi-threaded, which breaks
        // CLONE_NEWUSER).
        let output = Command::new("unshare")
            .args(["--user", "--map-root-user", "cat", "/proc/self/uid_map"])
            .output()
            .expect("failed to run unshare command");

        assert!(
            output.status.success(),
            "unshare failed:\nstderr: {}",
            String::from_utf8_lossy(&output.stderr),
        );

        let uid_map = String::from_utf8_lossy(&output.stdout);
        let fields: Vec<&str> = uid_map.split_whitespace().collect();
        assert_eq!(fields[0], "0", "inner uid should be 0");
        assert_eq!(fields[2], "1", "mapping length should be 1");
    }
}
