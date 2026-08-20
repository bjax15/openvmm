// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Network namespaces (`CLONE_NEWNET`).

use crate::unix::SyscallResult;
use std::io;
#[cfg(test)]
use std::path::PathBuf;

/// Enter a new network namespace via `unshare(CLONE_NEWNET)`.
///
/// After this call, the process has an isolated network stack with only a
/// loopback interface (which starts in the DOWN state). There are no routes,
/// no external interfaces, and no ability to communicate with the host
/// network unless explicitly configured (e.g., veth pairs).
///
/// Requires either `CAP_SYS_ADMIN` or being in a user namespace where the
/// process has that capability (which we achieve via `unshare(CLONE_NEWUSER)`).
pub fn enter_network_namespace() -> io::Result<()> {
    // SAFETY: unshare(CLONE_NEWNET) only affects the calling thread and
    // requires no pointer arguments.
    unsafe { libc::unshare(libc::CLONE_NEWNET) }.syscall_result()?;
    Ok(())
}

/// Bring the loopback interface (`lo`) up in the current network
/// namespace.
///
/// A fresh network namespace has `lo` present but administratively down,
/// so loopback traffic (127.0.0.0/8, ::1) is not deliverable. This
/// helper toggles `IFF_UP` on `lo` using `ioctl(SIOCSIFFLAGS)` — the
/// same approach `ip link set lo up` uses under the hood, minus the
/// netlink round trip.
///
/// Requires `CAP_NET_ADMIN` in the current network namespace, which
/// user-namespace root inherently has.
pub fn bring_up_loopback() -> io::Result<()> {
    use std::os::fd::FromRawFd;
    use std::os::fd::OwnedFd;

    // SAFETY: socket(2) with valid domain/type/protocol.
    let raw_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) }.syscall_result()?;
    // SAFETY: raw_fd is a fresh, non-negative fd from socket(2); we
    // take ownership so it is closed on drop.
    let fd: OwnedFd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let raw_fd = std::os::fd::AsRawFd::as_raw_fd(&fd);

    // Set up an ifreq referencing "lo".
    //
    // SAFETY: ifreq is C-layout POD; zero-initialization is valid.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (i, &b) in b"lo\0".iter().enumerate() {
        ifr.ifr_name[i] = b as libc::c_char;
    }

    // Read current flags.
    // SAFETY: SIOCGIFFLAGS with a valid ifreq pointer; the kernel fills
    // in ifr_ifru.ifru_flags on success.
    unsafe { libc::ioctl(raw_fd, libc::SIOCGIFFLAGS, &mut ifr) }.syscall_result()?;

    // OR in IFF_UP.
    //
    // SAFETY: after SIOCGIFFLAGS, ifr_ifru.ifru_flags is the active
    // union variant.
    unsafe {
        ifr.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
    }

    // Write the flags back.
    // SAFETY: SIOCSIFFLAGS with a valid ifreq pointer.
    unsafe { libc::ioctl(raw_fd, libc::SIOCSIFFLAGS, &ifr) }.syscall_result()?;

    Ok(())
}

/// Check whether the current process is in a non-initial network namespace by
/// comparing its network namespace link to that of pid 1.
///
/// Falls back to inspecting `/proc/net/dev` when the pid-1 comparison isn't
/// usable (e.g., we are pid 1 in a pid namespace).
#[cfg(test)]
pub fn in_network_namespace() -> io::Result<bool> {
    let self_ns: PathBuf = fs_err::read_link("/proc/self/ns/net")?;

    // If we are PID 1 (inside a PID namespace), /proc/1/ns/net refers to
    // ourselves. Use the interface-count fallback directly in that case.
    // SAFETY: getpid() is an always-safe read-only query.
    let is_pid_1 = unsafe { libc::getpid() } == 1;

    if !is_pid_1 {
        if let Ok(init_ns) = fs_err::read_link("/proc/1/ns/net") {
            return Ok(self_ns != init_ns);
        }
    }

    // Fall back to checking if we only have loopback and it's down.
    let interfaces = fs_err::read_to_string("/proc/net/dev")?;
    // In a fresh network namespace, only "lo" exists (and possibly no
    // entries at all).
    let iface_count = interfaces
        .lines()
        .skip(2) // skip header lines
        .filter(|l| !l.trim().starts_with("lo:"))
        .count();
    Ok(iface_count == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use test_with_tracing::test;

    #[test]
    fn not_in_network_namespace_by_default() {
        let in_ns = in_network_namespace().expect("failed to check network namespace");
        assert!(
            !in_ns,
            "test runner unexpectedly in a non-init network namespace"
        );
    }

    #[test]
    fn enter_network_namespace_isolates_interfaces() {
        // Use unshare command to enter both user + network namespace and
        // list interfaces — should only see "lo".
        let output = Command::new("unshare")
            .args(["--user", "--net", "cat", "/proc/net/dev"])
            .output()
            .expect("failed to run unshare");

        assert!(
            output.status.success(),
            "unshare failed:\nstderr: {}",
            String::from_utf8_lossy(&output.stderr),
        );

        let dev_output = String::from_utf8_lossy(&output.stdout);
        let interfaces: Vec<&str> = dev_output
            .lines()
            .skip(2) // header lines
            .map(|l| l.trim().split(':').next().unwrap_or(""))
            .collect();

        assert_eq!(
            interfaces,
            vec!["lo"],
            "should only have loopback interface, got: {interfaces:?}",
        );
    }

    #[test]
    fn network_namespace_blocks_connections() {
        // Try to connect to an external address from inside a network
        // namespace — should fail since there are no routes.
        let output = Command::new("unshare")
            .args([
                "--user",
                "--net",
                "bash",
                "-c",
                "echo test | nc -w 1 8.8.8.8 53 2>&1; echo exit=$?",
            ])
            .output()
            .expect("failed to run unshare");

        let stdout = String::from_utf8_lossy(&output.stdout);
        // nc should fail to connect (network unreachable or connection
        // refused).
        assert!(
            stdout.contains("exit=1") || !output.status.success(),
            "connection should fail inside network namespace:\n{stdout}",
        );
    }
}
