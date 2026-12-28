//! Real PID and private-file fixtures for the remote helper boundary.
use super::*;
use std::os::unix::fs::{symlink, PermissionsExt};

/// Keep a real shell helper alive, with no child processes left behind.
struct Fixture {
    _temp: tempfile::TempDir,
    state: PathBuf,
    executable: PathBuf,
    child: Child,
}

impl Fixture {
    /// Launch an exact, state-bound argv fixture and record its OS identity.
    fn start() -> anyhow::Result<Self> {
        let temp = tempfile::tempdir()?;
        let state = std::fs::canonicalize(temp.path())?;
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))?;
        crate::secure_store::directory(&dir(&state))?;
        std::fs::write(state.join("serve"), ": > ready\nwhile :; do :; done\n")?;
        // macOS /bin/sh re-execs /bin/bash after spawn; launch its final
        // native executable so the fixture has the exact identity it records.
        let shell = if cfg!(target_os = "macos") {
            "/bin/bash"
        } else {
            "/bin/sh"
        };
        let argv = vec![
            shell.into(),
            "serve".into(),
            "--state-dir".into(),
            dir(&state).join("tailscale").to_string_lossy().into_owned(),
        ];
        let child = Command::new(&argv[0])
            .args(&argv[1..])
            .current_dir(&state)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let mut fixture = Self {
            _temp: temp,
            state,
            executable: std::fs::canonicalize(shell)?,
            child,
        };
        // exec completion precedes the shell's script/argv initialization.
        // Record only after the script itself has reached its stable loop.
        let deadline = Instant::now() + Duration::from_secs(3);
        while !fixture.state.join("ready").is_file() {
            ensure!(
                fixture.child.try_wait()?.is_none(),
                "helper fixture exited before ready"
            );
            ensure!(
                Instant::now() < deadline,
                "helper fixture readiness timed out"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        write_helper_record(&fixture.state, "tailnet", &argv, fixture.child.id())?;
        Ok(fixture)
    }

    /// Read the exact private fixture record for controlled identity mutations.
    fn record(&self) -> anyhow::Result<HelperRecord> {
        let bytes = crate::secure_store::read(&pid_path(&self.state, "tailnet"), 65536)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Assert a rejected cleanup did not signal the fixture process or erase evidence.
    fn assert_preserved(&mut self) -> anyhow::Result<()> {
        assert!(
            self.child.try_wait()?.is_none(),
            "unverified process was signalled"
        );
        assert!(
            pid_path(&self.state, "tailnet").exists(),
            "unverified record was erased"
        );
        Ok(())
    }
}

impl Drop for Fixture {
    /// Always stop and reap the actual fixture, including error exits.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A real matching process is stopped and its record removed only after exit.
#[test]
fn a_verified_helper_is_reaped_and_verified_gone() -> anyhow::Result<()> {
    let mut fixture = Fixture::start()?;
    let state = fixture.state.clone();
    let executable = fixture.executable.clone();
    // Orphans are reaped by the OS parent. This owned child needs its parent
    // to wait concurrently, since macOS may report an unreaped zombie Unknown.
    std::thread::scope(|scope| -> anyhow::Result<()> {
        let waiter = scope.spawn(|| -> anyhow::Result<std::process::ExitStatus> {
            let deadline = Instant::now() + Duration::from_secs(7);
            loop {
                if let Some(exit) = fixture.child.try_wait()? {
                    return Ok(exit);
                }
                ensure!(Instant::now() < deadline, "fixture child did not exit");
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let cleanup = reap_helper(&state, "tailnet", &executable);
        let exit = waiter
            .join()
            .map_err(|_| anyhow::anyhow!("fixture waiter panicked"))??;
        cleanup?;
        assert!(exit.code().is_none());
        Ok(())
    })?;
    assert!(!pid_path(&fixture.state, "tailnet").exists());
    Ok(())
}

/// Stale PID starts, wrong UID, executable, argv and instance state all refuse signals.
#[test]
fn mismatched_helper_identities_never_signal_a_live_pid() -> anyhow::Result<()> {
    for mismatch in [
        "start",
        "uid",
        "executable",
        "argv",
        "state",
        "domain",
        "pid",
    ] {
        let mut fixture = Fixture::start()?;
        let mut record = fixture.record()?;
        match mismatch {
            "start" => record.process.started += 1,
            "uid" => record.process.uid = record.process.uid.wrapping_add(1),
            "executable" => record.process.executable = PathBuf::from("/unrelated/executable"),
            "argv" => record.process.argv.push("unrelated-argument".into()),
            "state" => record.state = record.state.join("other-instance"),
            "domain" => record.process.domain.push_str("-other-boot"),
            "pid" => record.process.pid = 1,
            _ => anyhow::bail!("unknown fixture mismatch"),
        }
        crate::secure_store::write(
            &pid_path(&fixture.state, "tailnet"),
            &serde_json::to_vec(&record)?,
        )?;
        assert!(
            reap_helper(&fixture.state, "tailnet", &fixture.executable).is_err(),
            "{mismatch}"
        );
        fixture.assert_preserved()?;
    }
    Ok(())
}

/// Legacy PID-only files cannot appoint a process to be killed.
#[test]
fn legacy_and_insecure_pid_records_are_preserved_without_signalling() -> anyhow::Result<()> {
    for invalid in ["legacy", "symlink", "hardlink", "public"] {
        let mut fixture = Fixture::start()?;
        let path = pid_path(&fixture.state, "tailnet");
        match invalid {
            "legacy" => {
                crate::secure_store::write(&path, fixture.child.id().to_string().as_bytes())?
            }
            "symlink" => {
                let target = path.with_extension("target");
                std::fs::rename(&path, &target)?;
                symlink(&target, &path)?;
            }
            "hardlink" => std::fs::hard_link(&path, path.with_extension("linked"))?,
            "public" => std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?,
            _ => anyhow::bail!("unknown fixture record"),
        }
        assert!(reap_helper(&fixture.state, "tailnet", &fixture.executable).is_err());
        fixture.assert_preserved()?;
    }
    Ok(())
}

/// Unsafe logs cannot change linked user data, even when rotation would truncate it.
#[test]
fn log_symlinks_hardlinks_and_public_files_are_never_truncated() -> anyhow::Result<()> {
    for invalid in ["symlink", "hardlink", "public", "fifo"] {
        let temp = tempfile::tempdir()?;
        let root = std::fs::canonicalize(temp.path())?;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
        let target = root.join("sentinel");
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)?;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))?;
        file.set_len(LOG_CAP_BYTES + 1)?;
        let path = root.join("helper.log");
        match invalid {
            "symlink" => symlink(&target, &path)?,
            "hardlink" => std::fs::hard_link(&target, &path)?,
            "public" => std::fs::write(&path, b"public data")?,
            "fifo" => {
                use std::os::unix::ffi::OsStrExt;
                let name = std::ffi::CString::new(path.as_os_str().as_bytes())?;
                ensure!(
                    unsafe { libc::mkfifo(name.as_ptr(), 0o600) } == 0,
                    "fixture FIFO failed"
                );
            }
            _ => anyhow::bail!("unknown fixture log"),
        }
        if invalid == "public" {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        }
        assert!(open_log(&path).is_err(), "{invalid}");
        assert_eq!(std::fs::metadata(&target)?.len(), LOG_CAP_BYTES + 1);
        if invalid == "public" {
            assert_eq!(std::fs::read(&path)?, b"public data");
        }
    }
    Ok(())
}

/// Valid private logs still rotate and append normally.
#[test]
fn private_regular_logs_keep_the_rotation_contract() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let root = std::fs::canonicalize(temp.path())?;
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
    let path = root.join("helper.log");
    let mut log = open_log(&path)?;
    log.set_len(LOG_CAP_BYTES + 1)?;
    drop(log);
    log = open_log(&path)?;
    assert_eq!(log.metadata()?.len(), 0);
    log.write_all(b"new log")?;
    assert_eq!(std::fs::read(&path)?, b"new log");
    Ok(())
}
