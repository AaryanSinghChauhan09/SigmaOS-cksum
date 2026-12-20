use pretty_assertions::assert_eq;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

fn gnu_cksum() -> Command {
    let mut c = Command::new("/usr/bin/cksum");
    c.arg0("cksum");
    c
}

fn sigmaos_cksum() -> Command {
    // argv[0] must be "cksum" for byte-identical diagnostics.
    let mut c = Command::new(env!("CARGO_BIN_EXE_cksum"));
    c.arg0("cksum");
    c
}

fn fixture() -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let d = std::env::temp_dir().join(format!(
        "cksum-test-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("f1"), b"hello world\n").unwrap();
    std::fs::write(d.join("empty"), b"").unwrap();
    std::fs::write(d.join("rand"), {
        let mut v = Vec::new();
        let mut x: u64 = 0x9e3779b97f4a7c15;
        for _ in 0..100_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            v.push((x & 0xff) as u8);
        }
        v
    })
    .unwrap();
    d
}

fn run_pair(args: &[&str], dir: &std::path::Path) -> (std::process::Output, std::process::Output) {
    let g = gnu_cksum().args(args).current_dir(dir).output().unwrap();
    let s = sigmaos_cksum()
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    (g, s)
}

fn assert_identical(args: &[&str]) {
    let d = fixture();
    let (g, s) = run_pair(args, &d);
    assert_eq!(
        (
            String::from_utf8_lossy(&g.stdout).into_owned(),
            String::from_utf8_lossy(&g.stderr).into_owned(),
            g.status.code()
        ),
        (
            String::from_utf8_lossy(&s.stdout).into_owned(),
            String::from_utf8_lossy(&s.stderr).into_owned(),
            s.status.code()
        ),
        "args: {args:?}"
    );
    // raw bytes must match too (covers --raw/-z NUL output)
    assert_eq!(g.stdout, s.stdout, "stdout bytes args: {args:?}");
    assert_eq!(g.stderr, s.stderr, "stderr bytes args: {args:?}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn posix_crc_vectors() {
    let d = fixture();
    for (name, want) in [("empty", "4294967295 0"), ("f1", "3733384285 12")] {
        let out = sigmaos_cksum().arg(name).current_dir(&d).output().unwrap();
        let line = String::from_utf8(out.stdout).unwrap();
        assert!(line.starts_with(&format!("{want} {name}")), "{line}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn print_matrix() {
    for args in [
        &["f1"][..],
        &["f1", "empty", "rand"][..],
        &["-a", "bsd", "f1"][..],
        &["-a", "sysv", "f1", "rand"][..],
        &["-a", "crc", "f1"][..],
        &["-a", "md5", "f1"][..],
        &["-a", "sha1", "rand"][..],
        &["-a", "sha224", "f1"][..],
        &["-a", "sha256", "rand"][..],
        &["-a", "sha384", "f1"][..],
        &["-a", "sha512", "rand"][..],
        &["-a", "blake2b", "f1"][..],
        &["-a", "blake2b", "-l", "128", "rand"][..],
        &["-a", "blake2b", "-l", "8", "f1"][..],
        &["-a", "blake2b", "--length=512", "rand"][..],
        &["-a", "sm3", "rand"][..],
        &["-a", "md5", "--base64", "f1"][..],
        &["-a", "sha512", "--base64", "rand"][..],
        &["-a", "sha256", "--raw", "f1"][..],
        &["-a", "md5", "--untagged", "f1", "empty"][..],
        &["-a", "sha1", "--untagged", "--base64", "f1"][..],
        &["-a", "sha384", "--tag", "rand"][..],
        &["-a", "blake2b", "-l", "256", "--tag", "f1"][..],
        &["--raw", "f1"][..],
        &["-a", "bsd", "--raw", "rand"][..],
        &["-a", "sysv", "--raw", "f1"][..],
        &["-a", "sm3", "--raw", "f1"][..],
        &["-a", "md5", "--debug", "f1"][..],
        &["--debug", "f1", "empty"][..],
        &["--debug", "nofile", "f1"][..],
        &["-z", "-a", "md5", "f1", "empty"][..],
        &["-a", "md5", "-t", "rand"][..],
        &["-a", "md5", "-b", "rand"][..],
        &["--untagged", "-a", "sha256", "f1", "empty", "rand"][..],
        &["--algorithm=sha512", "f1"][..],
        &["--alg=sha1", "f1"][..],
        &["f1", "-a", "md5"][..],
        &["--", "f1"][..],
        &["-cb", "md5sums.txt"][..],
    ] {
        assert_identical(args);
    }
}

#[test]
fn check_mode_matrix() {
    let d = fixture();
    // generate checksum files with GNU for identical inputs
    for (file, args) in [
        ("sums.txt", &["f1", "empty", "rand"][..]),
        ("mdsums.txt", &["-a", "md5", "f1", "rand"][..]),
        (
            "shasums.txt",
            &["-a", "sha256", "--untagged", "f1", "empty"][..],
        ),
        ("b64sums.txt", &["--base64", "-a", "sha1", "f1"][..]),
        ("smsums.txt", &["-a", "sm3", "f1", "rand"][..]),
    ] {
        let out = gnu_cksum().args(args).current_dir(&d).output().unwrap();
        std::fs::write(d.join(file), &out.stdout).unwrap();
    }
    std::fs::write(d.join("bad.txt"), b"badsum f1\n").unwrap();
    std::fs::write(d.join("malf.txt"), b"garbage line\nhello\n").unwrap();
    std::fs::write(
        d.join("miss.txt"),
        b"d41d8cd98f00b204e9800998ecf8427e  missing\n",
    )
    .unwrap();
    std::fs::create_dir_all(d.join("d")).unwrap();
    for args in [
        &["-c", "sums.txt"][..],
        &["-c", "mdsums.txt"][..],
        &["-c", "shasums.txt"][..],
        &["-c", "b64sums.txt"][..],
        &["-c", "smsums.txt"][..],
        &["-c", "--quiet", "mdsums.txt"][..],
        &["-c", "--status", "mdsums.txt"][..],
        &["-c", "--strict", "mdsums.txt"][..],
        &["-c", "--ignore-missing", "mdsums.txt"][..],
        &["-c", "-w", "mdsums.txt"][..],
        &["-c", "--warn", "mdsums.txt"][..],
        &["-c", "--status", "-w", "mdsums.txt"][..],
        &["-c", "--tag", "mdsums.txt"][..],
        &["-c", "--untagged", "shasums.txt"][..],
        &["-c", "-z", "mdsums.txt"][..],
        &["-c", "-a", "md5", "mdsums.txt"][..],
        &["-c", "-a", "sha256", "shasums.txt"][..],
        &["-c", "-a", "sm3", "smsums.txt"][..],
        &["-c", "bad.txt"][..],
        &["-c", "malf.txt"][..],
        &["-c", "--strict", "malf.txt"][..],
        &["-c", "miss.txt"][..],
        &["-c", "--ignore-missing", "miss.txt"][..],
        &["-c", "--quiet", "miss.txt"][..],
        &["-c", "/dev/null"][..],
        &["-c", "d"][..],
        &["-c", "nosuch.txt"][..],
    ] {
        assert_identical(args);
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn error_matrix() {
    for args in [
        &["-c", "-a", "bsd", "f1"][..],
        &["-c", "-a", "sysv", "f1"][..],
        &["-c", "-a", "crc", "f1"][..],
        &["-a", "md5", "--base64", "--raw", "f1"][..],
        &["-a", "md5", "--tag", "-t", "f1"][..],
        &["-c", "-z", "mdsums.txt"][..],
        &["-c", "-b", "mdsums.txt"][..],
        &["-c", "-t", "mdsums.txt"][..],
        &["--ignore-missing", "f1"][..],
        &["--status", "f1"][..],
        &["-w", "f1"][..],
        &["--quiet", "f1"][..],
        &["--strict", "f1"][..],
        &["-a", "md5", "--raw", "f1", "empty"][..],
        &["-c", "--raw", "mdsums.txt"][..],
        &["-a", "md5", "-l", "128", "f1"][..],
        &["-a", "blake2b", "-l", "12", "f1"][..],
        &["-a", "blake2b", "-l", "513", "f1"][..],
        &["-a", "blake2b", "-l", "xyz", "f1"][..],
        &["-a", "blake2b", "-l", "-8", "f1"][..],
        &["-a", "blake2b", "-l", "99999999999999999999", "f1"][..],
        &["-a", "blake2b", "-l", "0x80", "f1"][..],
        &["-a", "foo", "f1"][..],
        &["-a", "", "f1"][..],
        &["-a", "MD5", "f1"][..],
        &["--a", "sha1", "f1"][..],
        &["--alg", "sha1", "f1"][..],
        &["--bogus", "f1"][..],
        &["--bogus=x", "f1"][..],
        &["-Q", "f1"][..],
        &["-a"][..],
        &["-l"][..],
        &["--algorithm"][..],
        &["--algorithm=", "f1"][..],
        &["--check=x", "f1"][..],
        &["--quiet=x", "f1"][..],
        &["--chec", "mdsums.txt"][..],
        &["--he"][..],
        &["--vers"][..],
        &["--help"][..],
        &["--version"][..],
    ] {
        assert_identical(args);
    }
}
