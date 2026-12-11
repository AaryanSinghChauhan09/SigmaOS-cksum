#![forbid(unsafe_code)]
use sigmaos_cksum::posix_cksum;
use std::env;
use std::fs::File;
use std::io::{self, Read, Write};
use std::process::ExitCode;

fn cksum_reader<R: Read>(mut r: R) -> io::Result<(u32, u64)> {
    let mut data = Vec::new();
    r.read_to_end(&mut data)?;
    Ok(posix_cksum(&data))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "--version") {
        println!("Usage: cksum [OPTION]... [FILE]...\n\nPrint CRC checksum and byte counts.\n\n      --help        display this help and exit\n      --version     output version information and exit");
        return ExitCode::SUCCESS;
    }
    let mut files: Vec<String> = Vec::new();
    for a in &args {
        if a.starts_with('-') && a.len() > 1 && a != "-" {
            eprintln!("cksum: invalid option -- '{}'", &a[1..2]);
            eprintln!("Try 'cksum --help' for more information.");
            return ExitCode::from(1);
        } else {
            files.push(a.clone());
        }
    }
    if files.is_empty() {
        match cksum_reader(io::stdin().lock()) {
            Ok((c, n)) => println!("{c} {n}"),
            Err(e) => {
                eprintln!("cksum: {e}");
                return ExitCode::from(1);
            }
        }
        return ExitCode::SUCCESS;
    }
    let mut status = ExitCode::SUCCESS;
    for f in &files {
        if f == "-" {
            match cksum_reader(io::stdin().lock()) {
                Ok((c, n)) => println!("{c} {n}"),
                Err(e) => {
                    let _ = writeln!(io::stderr(), "cksum: {e}");
                    status = ExitCode::from(1);
                }
            }
            continue;
        }
        match File::open(f).and_then(cksum_reader) {
            Ok((c, n)) => println!("{c} {n} {f}"),
            Err(e) => {
                let _ = writeln!(io::stderr(), "cksum: {f}: {e}");
                status = ExitCode::from(1);
            }
        }
    }
    status
}
