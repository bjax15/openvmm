// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! User namespaces (`CLONE_NEWUSER`).

use crate::unix::SyscallResult;
use std::io;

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::process::Command;
    use std::process::Stdio;
    use test_with_tracing::test;

    #[test]
    fn user_namespace_code_runs_in_subprocess() {
        let (mut parent_stream, child_stream) =
            UnixStream::pair().expect("failed to create mapping socket");
        let child_fd = child_stream.as_raw_fd();
        // SAFETY: getuid()/getgid() are always-safe read-only queries.
        let outer_uid = unsafe { libc::getuid() };
        // SAFETY: See above.
        let outer_gid = unsafe { libc::getgid() };

        let mapper = std::thread::spawn(move || -> io::Result<()> {
            let mut pid = [0; size_of::<u32>()];
            parent_stream.read_exact(&mut pid)?;
            let pid = u32::from_ne_bytes(pid);
            let result =
                write_uid_map(pid, 0, outer_uid).and_then(|()| write_gid_map(pid, 0, outer_gid));
            parent_stream.write_all(&[0])?;
            result
        });

        let exe = std::env::current_exe().expect("failed to get test executable path");
        let mut command = Command::new(exe);
        command.args([
            "--exact",
            "unix::user_namespace::tests::helper_verify_user_namespace",
            "--ignored",
            "--nocapture",
        ]);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        // SAFETY: The closure calls only unshare(2), getpid(2), read(2), and
        // write(2), all of which are async-signal-safe between fork and exec.
        unsafe {
            command.pre_exec(move || {
                enter_user_namespace()?;

                let pid = libc::getpid().to_ne_bytes();
                if libc::write(child_fd, pid.as_ptr().cast(), pid.len()) != pid.len() as isize {
                    return Err(io::Error::last_os_error());
                }

                let mut ack = 0_u8;
                if libc::read(child_fd, (&mut ack as *mut u8).cast(), 1) != 1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn();
        drop(child_stream);
        let mapping_result = mapper.join().expect("uid/gid mapper panicked");
        let output = child
            .expect("failed to spawn user namespace helper")
            .wait_with_output()
            .expect("failed to wait for user namespace helper");
        mapping_result.expect("failed to write uid/gid maps");

        assert!(
            output.status.success(),
            "user namespace helper failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    #[test]
    #[ignore]
    fn helper_verify_user_namespace() {
        let uid_map = fs_err::read_to_string("/proc/self/uid_map").expect("failed to read uid map");
        let fields = uid_map.split_whitespace().collect::<Vec<_>>();
        assert_eq!(fields[0], "0", "inner uid should be 0");
        assert_eq!(fields[2], "1", "mapping length should be 1");
    }
}
