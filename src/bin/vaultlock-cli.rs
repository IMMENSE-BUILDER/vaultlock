use std::path::PathBuf;
use std::process::ExitCode;
use vaultlock::{
    LockOptions, SecurityProfile, UnlockOptions, human_bytes, inspect_header, inspect_vault,
    lock_path, unlock_path,
};
use zeroize::Zeroizing;

fn print_usage() {
    eprintln!(
        "\
VaultLock CLI — Argon2id + XChaCha20-Poly1305 file & folder locker

USAGE:
  vaultlock-cli lock <path> [-o <output.vlock>] [--profile standard|high|paranoid] [--delete] [--overwrite]
  vaultlock-cli unlock <vault.vlock> [-o <output_dir>] [--delete] [--overwrite]
  vaultlock-cli verify <vault.vlock>
  vaultlock-cli list <vault.vlock>
  vaultlock-cli info <vault.vlock>"
    );
}

fn prompt_password(prompt: &str) -> Result<Zeroizing<String>, String> {
    let pw = rpassword::prompt_password(prompt).map_err(|e| format!("failed to read password: {e}"))?;
    if pw.is_empty() {
        return Err("Password cannot be empty.".to_string());
    }
    Ok(Zeroizing::new(pw))
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return Ok(());
    }

    let mut rest = args.into_iter();
    let cmd = rest.next().unwrap_or_default();

    match cmd.as_str() {
        "lock" => {
            let input = rest
                .next()
                .ok_or_else(|| "Missing input path for 'lock'.".to_string())?;
            let mut output: Option<PathBuf> = None;
            let mut profile = SecurityProfile::Standard;
            let mut delete_original = false;
            let mut overwrite = false;

            while let Some(flag) = rest.next() {
                match flag.as_str() {
                    "-o" | "--output" => {
                        let p = rest
                            .next()
                            .ok_or_else(|| "Missing path after -o/--output.".to_string())?;
                        output = Some(PathBuf::from(p));
                    }
                    "--profile" => {
                        let val = rest
                            .next()
                            .ok_or_else(|| "Missing preset after --profile.".to_string())?;
                        profile = match val.to_ascii_lowercase().as_str() {
                            "standard" => SecurityProfile::Standard,
                            "high" => SecurityProfile::High,
                            "paranoid" => SecurityProfile::Paranoid,
                            other => return Err(format!("Unknown profile '{other}' (use standard, high, or paranoid).")),
                        };
                    }
                    "--delete" => delete_original = true,
                    "--overwrite" => overwrite = true,
                    other => return Err(format!("Unknown option '{other}'.")),
                }
            }

            let pw = prompt_password("Enter password: ")?;
            let confirm = prompt_password("Confirm password: ")?;
            if *pw != *confirm {
                return Err("Passwords do not match.".to_string());
            }

            let mut opts = LockOptions::new(PathBuf::from(input), profile.params());
            opts.output = output;
            opts.delete_original = delete_original;
            opts.overwrite = overwrite;

            let report = lock_path(&opts, &pw, None, |_| {}).map_err(|e| e.to_string())?;
            println!(
                "Locked \"{}\" ({}) -> {} ({}, {:.2}s)",
                report.original_name,
                report.payload_kind.label(),
                report
                    .output_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
                human_bytes(report.output_bytes),
                report.elapsed.as_secs_f32()
            );
            if report.original_deleted {
                println!("Original removed.");
            }
            Ok(())
        }
        "unlock" => {
            let vault = rest
                .next()
                .ok_or_else(|| "Missing vault path for 'unlock'.".to_string())?;
            let mut output_dir: Option<PathBuf> = None;
            let mut delete_vault = false;
            let mut overwrite = false;

            while let Some(flag) = rest.next() {
                match flag.as_str() {
                    "-o" | "--output" => {
                        let p = rest
                            .next()
                            .ok_or_else(|| "Missing directory after -o/--output.".to_string())?;
                        output_dir = Some(PathBuf::from(p));
                    }
                    "--delete" => delete_vault = true,
                    "--overwrite" => overwrite = true,
                    other => return Err(format!("Unknown option '{other}'.")),
                }
            }

            let pw = prompt_password("Enter vault password: ")?;
            let mut opts = UnlockOptions::new(PathBuf::from(vault));
            opts.output_dir = output_dir;
            opts.delete_vault = delete_vault;
            opts.overwrite = overwrite;

            let report = unlock_path(&opts, &pw, None, |_| {}).map_err(|e| e.to_string())?;
            println!(
                "Unlocked \"{}\" -> {} ({} files, {} folders, {}, {:.2}s)",
                report.original_name,
                report
                    .output_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
                report.file_count,
                report.dir_count,
                human_bytes(report.output_bytes),
                report.elapsed.as_secs_f32()
            );
            if report.original_deleted {
                println!("Vault file removed.");
            }
            Ok(())
        }
        "verify" => {
            let vault = rest
                .next()
                .ok_or_else(|| "Missing vault path for 'verify'.".to_string())?;
            let pw = prompt_password("Enter vault password: ")?;
            let insp = inspect_vault(PathBuf::from(vault).as_path(), &pw, None, |_| {})
                .map_err(|e| e.to_string())?;
            println!(
                "OK — Authentic vault \"{}\" ({}, {} entries, {} plaintext, {:.2}s)",
                insp.original_name,
                insp.header.payload_kind.label(),
                insp.entries.len(),
                human_bytes(insp.total_plaintext_bytes),
                insp.elapsed.as_secs_f32()
            );
            Ok(())
        }
        "list" => {
            let vault = rest
                .next()
                .ok_or_else(|| "Missing vault path for 'list'.".to_string())?;
            let pw = prompt_password("Enter vault password: ")?;
            let insp = inspect_vault(PathBuf::from(vault).as_path(), &pw, None, |_| {})
                .map_err(|e| e.to_string())?;
            for entry in &insp.entries {
                if entry.is_dir {
                    println!("DIR   {}", entry.path);
                } else {
                    println!("FILE  {:>10}  {}", human_bytes(entry.size), entry.path);
                }
            }
            Ok(())
        }
        "info" => {
            let vault = rest
                .next()
                .ok_or_else(|| "Missing vault path for 'info'.".to_string())?;
            let (header, size) = inspect_header(PathBuf::from(vault).as_path())
                .map_err(|e| e.to_string())?;
            println!("Format version : v{}", header.version);
            println!("Payload type   : {}", header.payload_kind.label());
            println!("KDF            : {}", header.profile_label());
            println!("Chunk size     : {}", human_bytes(header.chunk_size as u64));
            println!("Vault size     : {}", human_bytes(size));
            Ok(())
        }
        other => {
            print_usage();
            Err(format!("Unknown command '{other}'."))
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}
