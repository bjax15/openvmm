// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `PR_SET_NO_NEW_PRIVS`: prevent a process (and its descendants) from ever
//! gaining new privileges through execve.

use crate::unix::SyscallResult;
use std::io;

/// Apply the `PR_SET_NO_NEW_PRIVS` flag to the calling process.
///
/// Once set, this is irreversible for the process and all its descendants.
/// It prevents gaining new privileges through execve (e.g., setuid binaries
/// are executed but without elevated privileges).
pub fn set_no_new_privs() -> io::Result<()> {
    // SAFETY: prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) affects only the
    // calling thread/process and requires no pointer arguments.
    unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) }.syscall_result()?;
    Ok(())
}

/// Check whether `PR_SET_NO_NEW_PRIVS` is currently set on the calling process.
#[cfg(test)]
pub fn get_no_new_privs() -> io::Result<bool> {
    // SAFETY: prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) is a read-only query.
    let ret = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) }.syscall_result()?;
    Ok(ret != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use test_with_tracing::test;

    // no_new_privs is irreversible, so we test it in a subprocess to avoid
    // contaminating the test runner process.

    #[test]
    fn not_set_by_default() {
        let is_set = get_no_new_privs().expect("prctl GET_NO_NEW_PRIVS failed");
        // The test runner itself shouldn't have no_new_privs set (unless
        // something external set it). This is a sanity check.
        assert!(!is_set, "no_new_privs unexpectedly set on test runner");
    }

    #[test]
    fn set_in_subprocess() {
        let exe = std::env::current_exe().expect("failed to get test executable path");

        // Run a helper test in a subprocess so the irreversible flag
        // doesn't affect other tests.
        let output = Command::new(&exe)
            .arg("--exact")
            .arg("unix::no_new_privs::tests::helper_set_and_verify")
            .arg("--ignored")
            .arg("--nocapture")
            .output()
            .expect("failed to spawn subprocess");

        assert!(
            output.status.success(),
            "subprocess failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    /// Helper test that actually sets no_new_privs. Runs only when invoked
    /// explicitly by `set_in_subprocess` (marked `#[ignore]`).
    #[test]
    #[ignore]
    fn helper_set_and_verify() {
        assert!(!get_no_new_privs().unwrap(), "should not be set initially");
        set_no_new_privs().expect("failed to set no_new_privs");
        assert!(get_no_new_privs().unwrap(), "should be set after prctl");
    }
}
