use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use tar::{Builder, EntryType, Header};
use vaultlock::archive::{extract_folder, validate_archive_path, validate_single_component};
use vaultlock::crypto::{ChunkDecryptReader, ChunkEncryptWriter, derive_key};
use vaultlock::format::{
    HEADER_LEN, KdfParams, MIN_CHUNK_SIZE, MIN_M_COST_KIB, PayloadKind, V2_ENVELOPE_LEN,
    VaultHeader,
};
use vaultlock::{
    LockOptions, UnlockOptions, VaultError, VaultFormat, inspect_header, inspect_vault,
    lock_dual_path, lock_path, password_strength, unlock_path,
};

fn fast_kdf() -> KdfParams {
    KdfParams {
        m_cost_kib: MIN_M_COST_KIB,
        t_cost: 1,
        p_cost: 1,
    }
}

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let mut rand_bytes = [0u8; 6];
        getrandom::fill(&mut rand_bytes).unwrap();
        let hex: String = rand_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("vaultlock-test-{label}-{hex}"));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn has_leftover_temp(dir: &Path) -> bool {
    fs::read_dir(dir).unwrap().any(|entry| {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        name.starts_with(".vaultlock-")
    })
}

#[test]
fn single_file_roundtrip_and_hidden_filename() {
    let tmp = TestDir::new("single");
    let src = tmp.path().join("super_secret_tax_2026.txt");
    let payload = b"Top secret tax record \x00\x01\xff\xfe data!";
    fs::write(&src, payload).unwrap();

    // Save with an opaque outer name to verify inner filename restoration & privacy.
    let vault = tmp.path().join("opaque.vlock");
    let mut lock_opts =
        LockOptions::new(src.clone(), fast_kdf()).with_format(VaultFormat::LegacyV1);
    lock_opts.output = Some(vault.clone());
    lock_opts.chunk_size = MIN_CHUNK_SIZE;
    let lock_rep = lock_path(&lock_opts, "correct horse battery staple", None, |_| {}).unwrap();
    assert_eq!(lock_rep.payload_kind, PayloadKind::SingleFile);
    assert_eq!(lock_rep.original_name, "super_secret_tax_2026.txt");
    assert!(!lock_rep.original_deleted);
    assert!(src.exists());

    // Original filename and plaintext must never appear in the ciphertext container.
    let raw_vault = fs::read(&vault).unwrap();
    assert!(!raw_vault.windows(16).any(|w| w == b"super_secret_tax"));
    assert!(!raw_vault.windows(16).any(|w| w == b"Top secret tax r"));

    // Header inspect requires no password.
    let (hdr, size) = inspect_header(&vault).unwrap();
    assert_eq!(hdr.payload_kind, PayloadKind::SingleFile);
    assert_eq!(size, raw_vault.len() as u64);

    // Full verify/list without writing to disk.
    let insp = inspect_vault(&vault, "correct horse battery staple", None, |_| {}).unwrap();
    assert_eq!(insp.original_name, "super_secret_tax_2026.txt");
    assert_eq!(insp.total_plaintext_bytes, payload.len() as u64);
    assert_eq!(insp.entries.len(), 1);

    // Unlock to a separate folder restores exact original filename & bytes.
    let out_dir = tmp.path().join("restored");
    fs::create_dir_all(&out_dir).unwrap();
    let mut unlock_opts = UnlockOptions::new(vault.clone());
    unlock_opts.output_dir = Some(out_dir.clone());
    let unlock_rep =
        unlock_path(&unlock_opts, "correct horse battery staple", None, |_| {}).unwrap();
    let restored = out_dir.join("super_secret_tax_2026.txt");
    assert_eq!(unlock_rep.output_path, Some(restored.clone()));
    assert_eq!(fs::read(&restored).unwrap(), payload);
    assert!(!has_leftover_temp(&out_dir));
    assert!(vault.exists());
}

#[test]
fn empty_file_roundtrip() {
    let tmp = TestDir::new("empty-file");
    let src = tmp.path().join("blank.bin");
    fs::write(&src, b"").unwrap();

    let mut lock_opts = LockOptions::new(src.clone(), fast_kdf());
    lock_opts.chunk_size = MIN_CHUNK_SIZE;
    let vault = lock_path(&lock_opts, "pw-empty!", None, |_| {})
        .unwrap()
        .output_path
        .unwrap();

    let out_dir = tmp.path().join("out");
    fs::create_dir_all(&out_dir).unwrap();
    let mut unlock_opts = UnlockOptions::new(vault);
    unlock_opts.output_dir = Some(out_dir.clone());
    unlock_path(&unlock_opts, "pw-empty!", None, |_| {}).unwrap();
    assert_eq!(fs::read(out_dir.join("blank.bin")).unwrap(), b"");
}

#[test]
fn multi_chunk_exact_and_ragged_boundaries() {
    let tmp = TestDir::new("multichunk");
    for (name, len) in [
        ("exact_one.bin", MIN_CHUNK_SIZE as usize),
        ("exact_three.bin", MIN_CHUNK_SIZE as usize * 3),
        ("ragged.bin", MIN_CHUNK_SIZE as usize * 2 + 17),
    ] {
        let src = tmp.path().join(name);
        let data: Vec<u8> = (0..len).map(|i| ((i * 31 + 7) % 256) as u8).collect();
        fs::write(&src, &data).unwrap();

        let mut lock_opts = LockOptions::new(src, fast_kdf());
        lock_opts.chunk_size = MIN_CHUNK_SIZE;
        let vault = lock_path(&lock_opts, "chunk-pass", None, |_| {})
            .unwrap()
            .output_path
            .unwrap();

        let out_dir = tmp.path().join(format!("out-{name}"));
        fs::create_dir_all(&out_dir).unwrap();
        let mut unlock_opts = UnlockOptions::new(vault);
        unlock_opts.output_dir = Some(out_dir.clone());
        unlock_path(&unlock_opts, "chunk-pass", None, |_| {}).unwrap();
        assert_eq!(fs::read(out_dir.join(name)).unwrap(), data);
    }
}

#[test]
fn folder_roundtrip_nested_empty_unicode_and_long_names() {
    let tmp = TestDir::new("folder");
    let src_dir = tmp.path().join("MySecretFolder");
    fs::create_dir_all(src_dir.join("empty_sub")).unwrap();
    fs::create_dir_all(src_dir.join("nested/deeper")).unwrap();

    let unicode_name = "秘密-vault-2026.txt";
    let long_name = format!("{}.txt", "a".repeat(120));
    fs::write(src_dir.join("root.txt"), b"hello root").unwrap();
    fs::write(
        src_dir.join("nested").join(unicode_name),
        "日本語とEnglish".as_bytes(),
    )
    .unwrap();
    fs::write(
        src_dir.join("nested/deeper").join(&long_name),
        b"long file body",
    )
    .unwrap();

    let vault = tmp.path().join("hidden.vlock");
    let mut lock_opts = LockOptions::new(src_dir.clone(), fast_kdf());
    lock_opts.output = Some(vault.clone());
    lock_opts.chunk_size = MIN_CHUNK_SIZE;
    let rep = lock_path(&lock_opts, "folder-pw-123!", None, |_| {}).unwrap();
    assert_eq!(rep.payload_kind, PayloadKind::FolderArchive);
    assert_eq!(rep.file_count, 3);
    assert_eq!(rep.dir_count, 4);

    // Ensure secret folder/file names do not leak in ciphertext.
    let raw = fs::read(&vault).unwrap();
    assert!(!raw.starts_with(b"VLCK"));
    assert!(!raw.windows(14).any(|w| w == b"MySecretFolder"));
    assert!(!raw.windows(10).any(|w| w == b"hello root"));

    let insp = inspect_vault(&vault, "folder-pw-123!", None, |_| {}).unwrap();
    assert_eq!(insp.header.version, 2);
    assert_eq!(insp.original_name, "MySecretFolder");
    assert!(
        insp.entries
            .iter()
            .any(|e| e.path.ends_with("empty_sub") && e.is_dir)
    );
    assert!(
        insp.entries
            .iter()
            .any(|e| e.path.ends_with(unicode_name) && !e.is_dir)
    );

    let out_dir = tmp.path().join("restored");
    fs::create_dir_all(&out_dir).unwrap();
    let mut unlock_opts = UnlockOptions::new(vault);
    unlock_opts.output_dir = Some(out_dir.clone());
    unlock_path(&unlock_opts, "folder-pw-123!", None, |_| {}).unwrap();

    let rroot = out_dir.join("MySecretFolder");
    assert!(rroot.join("empty_sub").is_dir());
    assert_eq!(fs::read(rroot.join("root.txt")).unwrap(), b"hello root");
    assert_eq!(
        fs::read_to_string(rroot.join("nested").join(unicode_name)).unwrap(),
        "日本語とEnglish"
    );
    assert_eq!(
        fs::read(rroot.join("nested/deeper").join(&long_name)).unwrap(),
        b"long file body"
    );
    assert!(!has_leftover_temp(&out_dir));
}

#[test]
fn empty_folder_roundtrip() {
    let tmp = TestDir::new("empty-folder");
    let src_dir = tmp.path().join("NothingHere");
    fs::create_dir_all(&src_dir).unwrap();

    let vault = lock_path(&LockOptions::new(src_dir, fast_kdf()), "pw", None, |_| {})
        .unwrap()
        .output_path
        .unwrap();

    let out_dir = tmp.path().join("out");
    fs::create_dir_all(&out_dir).unwrap();
    let mut unlock_opts = UnlockOptions::new(vault);
    unlock_opts.output_dir = Some(out_dir.clone());
    unlock_path(&unlock_opts, "pw", None, |_| {}).unwrap();
    assert!(out_dir.join("NothingHere").is_dir());
}

#[test]
fn wrong_password_tampering_truncation_trailing_and_reorder_fail() {
    let tmp = TestDir::new("tamper");
    let src = tmp.path().join("data.bin");
    let data = vec![42u8; MIN_CHUNK_SIZE as usize * 2 + 500];
    fs::write(&src, &data).unwrap();

    let mut lock_opts = LockOptions::new(src, fast_kdf()).with_format(VaultFormat::LegacyV1);
    lock_opts.chunk_size = MIN_CHUNK_SIZE;
    let vault = lock_path(&lock_opts, "right-password", None, |_| {})
        .unwrap()
        .output_path
        .unwrap();
    let orig_bytes = fs::read(&vault).unwrap();

    let out_dir = tmp.path().join("out");
    fs::create_dir_all(&out_dir).unwrap();

    // 1. Wrong password (and delete_vault must NOT fire on failure!)
    let mut unlock_opts = UnlockOptions::new(vault.clone());
    unlock_opts.output_dir = Some(out_dir.clone());
    unlock_opts.delete_vault = true;
    let err = unlock_path(&unlock_opts, "wrong-password", None, |_| {}).unwrap_err();
    assert!(matches!(err, VaultError::AuthenticationFailed));
    assert!(vault.exists());
    assert!(!has_leftover_temp(&out_dir));
    assert!(fs::read_dir(&out_dir).unwrap().next().is_none());

    // 2. Tamper header byte (salt byte -> authentication fails)
    let mut bad_hdr = orig_bytes.clone();
    bad_hdr[30] ^= 0x01;
    let bad_hdr_path = tmp.path().join("bad_hdr.vlock");
    fs::write(&bad_hdr_path, &bad_hdr).unwrap();
    let err = inspect_vault(&bad_hdr_path, "right-password", None, |_| {}).unwrap_err();
    assert!(matches!(err, VaultError::AuthenticationFailed));

    // 3. Tamper chunk 0 is_last byte
    let mut bad_flag = orig_bytes.clone();
    bad_flag[HEADER_LEN] = 1;
    let bad_flag_path = tmp.path().join("bad_flag.vlock");
    fs::write(&bad_flag_path, &bad_flag).unwrap();
    let err = inspect_vault(&bad_flag_path, "right-password", None, |_| {}).unwrap_err();
    assert!(matches!(err, VaultError::AuthenticationFailed));

    // 4. Tamper last byte (inside final chunk tag) -> nothing extracted
    let mut bad_tail = orig_bytes.clone();
    *bad_tail.last_mut().unwrap() ^= 0x80;
    let bad_tail_path = tmp.path().join("bad_tail.vlock");
    fs::write(&bad_tail_path, &bad_tail).unwrap();
    let mut unlock_bad = UnlockOptions::new(bad_tail_path);
    unlock_bad.output_dir = Some(out_dir.clone());
    let err = unlock_path(&unlock_bad, "right-password", None, |_| {}).unwrap_err();
    assert!(matches!(err, VaultError::AuthenticationFailed));
    assert!(!has_leftover_temp(&out_dir));
    assert!(fs::read_dir(&out_dir).unwrap().next().is_none());

    // 5. Truncate final chunk
    let trunc_path = tmp.path().join("trunc.vlock");
    fs::write(&trunc_path, &orig_bytes[..orig_bytes.len() - 10]).unwrap();
    let err = inspect_vault(&trunc_path, "right-password", None, |_| {}).unwrap_err();
    assert!(matches!(err, VaultError::UnexpectedEof));

    // 6. Trailing byte appended after final chunk
    let mut trailing = orig_bytes.clone();
    trailing.push(0x00);
    let trail_path = tmp.path().join("trail.vlock");
    fs::write(&trail_path, &trailing).unwrap();
    let err = inspect_vault(&trail_path, "right-password", None, |_| {}).unwrap_err();
    assert!(matches!(err, VaultError::TrailingData));

    // 7. Chunk reorder (swap chunk 0 and chunk 1)
    let c0_len = u32::from_be_bytes(
        orig_bytes[HEADER_LEN + 1..HEADER_LEN + 5]
            .try_into()
            .unwrap(),
    ) as usize;
    let c0_end = HEADER_LEN + 5 + c0_len;
    let c1_len =
        u32::from_be_bytes(orig_bytes[c0_end + 1..c0_end + 5].try_into().unwrap()) as usize;
    let c1_end = c0_end + 5 + c1_len;
    let mut swapped = Vec::with_capacity(orig_bytes.len());
    swapped.extend_from_slice(&orig_bytes[..HEADER_LEN]);
    swapped.extend_from_slice(&orig_bytes[c0_end..c1_end]);
    swapped.extend_from_slice(&orig_bytes[HEADER_LEN..c0_end]);
    swapped.extend_from_slice(&orig_bytes[c1_end..]);
    let swap_path = tmp.path().join("swapped.vlock");
    fs::write(&swap_path, &swapped).unwrap();
    let err = inspect_vault(&swap_path, "right-password", None, |_| {}).unwrap_err();
    assert!(matches!(err, VaultError::AuthenticationFailed));
}

#[test]
fn overwrite_guard_and_delete_original() {
    let tmp = TestDir::new("overwrite");
    let src = tmp.path().join("note.txt");
    fs::write(&src, b"keep safe").unwrap();

    let lock_opts = LockOptions::new(src.clone(), fast_kdf()).with_format(VaultFormat::LegacyV1);
    let vault = lock_path(&lock_opts, "pw", None, |_| {})
        .unwrap()
        .output_path
        .unwrap();

    // Second lock refuses overwrite by default.
    let err = lock_path(&lock_opts, "pw", None, |_| {}).unwrap_err();
    assert!(matches!(err, VaultError::AlreadyExists(_)));

    // Explicitly allowing overwrite and delete_original works cleanly.
    let mut lock_del = LockOptions::new(src.clone(), fast_kdf()).with_format(VaultFormat::LegacyV1);
    lock_del.overwrite = true;
    lock_del.delete_original = true;
    let rep = lock_path(&lock_del, "pw", None, |_| {}).unwrap();
    assert!(rep.original_deleted);
    assert!(!src.exists());
    assert!(vault.exists());

    // Unlock restores note.txt, second unlock refuses overwrite unless requested.
    let unlock_opts = UnlockOptions::new(vault.clone());
    unlock_path(&unlock_opts, "pw", None, |_| {}).unwrap();
    assert_eq!(fs::read(&src).unwrap(), b"keep safe");
    let err = unlock_path(&unlock_opts, "pw", None, |_| {}).unwrap_err();
    assert!(matches!(err, VaultError::AlreadyExists(_)));

    // Unlock with overwrite + delete_vault removes the vault cleanly on Windows
    // (verifies the vault file handle is closed before deletion).
    let mut unlock_del = UnlockOptions::new(vault.clone());
    unlock_del.overwrite = true;
    unlock_del.delete_vault = true;
    let rep = unlock_path(&unlock_del, "pw", None, |_| {}).unwrap();
    assert!(rep.original_deleted);
    assert!(!vault.exists());
    assert_eq!(fs::read(&src).unwrap(), b"keep safe");
    assert!(!has_leftover_temp(tmp.path()));
}

#[test]
fn cannot_lock_folder_into_itself() {
    let tmp = TestDir::new("nested-out");
    let dir = tmp.path().join("Folder");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("a.txt"), b"x").unwrap();

    let mut opts = LockOptions::new(dir.clone(), fast_kdf());
    opts.output = Some(dir.join("inside.vlock"));
    let err = lock_path(&opts, "pw", None, |_| {}).unwrap_err();
    assert!(matches!(err, VaultError::InvalidHeader(_)));
}

#[test]
fn cancel_leaves_no_temp_files() {
    let tmp = TestDir::new("cancel");
    let src = tmp.path().join("big.bin");
    fs::write(&src, vec![9u8; MIN_CHUNK_SIZE as usize * 3]).unwrap();

    let cancel = AtomicBool::new(true);
    let opts = LockOptions::new(src.clone(), fast_kdf());
    let err = lock_path(&opts, "pw", Some(&cancel), |_| {}).unwrap_err();
    assert!(matches!(err, VaultError::Cancelled));
    assert!(!has_leftover_temp(tmp.path()));
    assert!(src.exists());
}

#[test]
fn header_validation_rejects_malformed_parameters() {
    let hdr = VaultHeader::new(PayloadKind::SingleFile, fast_kdf(), MIN_CHUNK_SIZE).unwrap();
    let encoded = hdr.encode();
    assert_eq!(VaultHeader::decode(&encoded).unwrap(), hdr);

    let mut bad = encoded;
    bad[0] = b'X';
    assert!(matches!(
        VaultHeader::decode(&bad),
        Err(VaultError::InvalidMagic)
    ));

    let mut bad = encoded;
    bad[4..6].copy_from_slice(&99u16.to_be_bytes());
    assert!(matches!(
        VaultHeader::decode(&bad),
        Err(VaultError::UnsupportedVersion(99))
    ));

    let mut bad = encoded;
    bad[7] = 1; // reserved flag byte
    assert!(matches!(
        VaultHeader::decode(&bad),
        Err(VaultError::InvalidHeader(_))
    ));

    let mut bad = encoded;
    bad[8..12].copy_from_slice(&u32::MAX.to_be_bytes()); // OOM DoS attempt
    assert!(matches!(
        VaultHeader::decode(&bad),
        Err(VaultError::InvalidHeader(_))
    ));

    let mut bad = encoded;
    bad[77] = 0xAA; // non-zero padding
    assert!(matches!(
        VaultHeader::decode(&bad),
        Err(VaultError::InvalidHeader(_))
    ));
}

#[test]
fn path_validation_blocks_traversal_and_windows_hazards() {
    for bad in [
        "",
        ".",
        "..",
        "a/b",
        "a\\b",
        "file:stream",
        "CON",
        "nul.txt",
        "COM1",
        "lpt9.dat",
        "trailing.",
        "trailing ",
        "bad?name",
        "bad*name",
        "bad\0name",
    ] {
        assert!(
            validate_single_component(bad).is_err(),
            "expected '{bad}' to be rejected"
        );
    }

    for bad_path in [
        "../escape.txt",
        "/abs/path.txt",
        "root/../evil.txt",
        "C:/win/x",
    ] {
        assert!(
            validate_archive_path(Path::new(bad_path)).is_err(),
            "expected '{bad_path}' to be rejected"
        );
    }
    assert!(validate_single_component("report_2026.pdf").is_ok());
    assert!(validate_single_component("日本語.txt").is_ok());
}

#[test]
fn archive_extractor_rejects_symlinks_and_escapes() {
    let tmp = TestDir::new("evil-tar");

    // Archive containing a symlink entry.
    let mut tar_bytes = Vec::new();
    {
        let mut b = Builder::new(&mut tar_bytes);
        let mut h = Header::new_gnu();
        h.set_entry_type(EntryType::Symlink);
        h.set_size(0);
        h.set_link_name("C:/Windows/System32").unwrap();
        h.set_cksum();
        b.append_data(&mut h, "root/evil_link", std::io::empty())
            .unwrap();
        b.finish().unwrap();
    }
    let err = extract_folder(tar_bytes.as_slice(), tmp.path(), None).unwrap_err();
    assert!(matches!(err, VaultError::UnsafePath(_)));

    // Archive escaping root folder.
    let mut tar_bytes2 = Vec::new();
    {
        let mut b = Builder::new(&mut tar_bytes2);
        let mut h = Header::new_gnu();
        h.set_entry_type(EntryType::Regular);
        h.set_size(4);
        h.set_cksum();
        b.append_data(&mut h, "root1/a.txt", &b"test"[..]).unwrap();
        let mut h2 = Header::new_gnu();
        h2.set_entry_type(EntryType::Regular);
        h2.set_size(4);
        h2.set_cksum();
        b.append_data(&mut h2, "root2/b.txt", &b"evil"[..]).unwrap();
        b.finish().unwrap();
    }
    let stage = tmp.path().join("stage2");
    fs::create_dir_all(&stage).unwrap();
    let err = extract_folder(tar_bytes2.as_slice(), &stage, None).unwrap_err();
    assert!(matches!(err, VaultError::UnsafePath(_)));
}

#[test]
fn stream_roundtrip_direct_and_password_strength() {
    let header = VaultHeader::new(PayloadKind::SingleFile, fast_kdf(), MIN_CHUNK_SIZE).unwrap();
    let key = derive_key("unit-test-pw", &header.salt, header.kdf).unwrap();
    let mut out = Vec::new();
    {
        let mut enc = ChunkEncryptWriter::new(&mut out, &header, &key, None, None).unwrap();
        enc.write_all(b"part1-").unwrap();
        enc.write_all(b"part2").unwrap();
        enc.finish().unwrap();
    }
    let mut cursor = std::io::Cursor::new(&out);
    let (parsed, aad) = VaultHeader::read_from(&mut cursor).unwrap();
    let mut dec = ChunkDecryptReader::new(cursor, &parsed, aad, &key, None, None);
    let mut plain = Vec::new();
    std::io::Read::read_to_end(&mut dec, &mut plain).unwrap();
    assert_eq!(plain, b"part1-part2");

    assert_eq!(password_strength("").0, 0);
    assert_eq!(password_strength("abc").0, 1);
    assert!(password_strength("Correct!Horse#Battery99Staple").0 >= 3);
}

#[test]
fn corrupt_inner_filename_rejected_on_single_file() {
    let tmp = TestDir::new("bad-inner");
    let header = VaultHeader::new(PayloadKind::SingleFile, fast_kdf(), MIN_CHUNK_SIZE).unwrap();
    let key = derive_key("pw", &header.salt, header.kdf).unwrap();
    let vault = tmp.path().join("evil_name.vlock");
    let file = File::create(&vault).unwrap();
    let mut enc = ChunkEncryptWriter::new(file, &header, &key, None, None).unwrap();
    let evil = b"../evil.exe";
    enc.write_all(&(evil.len() as u16).to_be_bytes()).unwrap();
    enc.write_all(evil).unwrap();
    enc.write_all(b"payload").unwrap();
    enc.finish().unwrap();

    let out_dir = tmp.path().join("out");
    fs::create_dir_all(&out_dir).unwrap();
    let mut opts = UnlockOptions::new(vault);
    opts.output_dir = Some(out_dir.clone());
    let err = unlock_path(&opts, "pw", None, |_| {}).unwrap_err();
    assert!(matches!(err, VaultError::UnsafePath(_)));
    assert!(!has_leftover_temp(&out_dir));
}

#[test]
fn inspect_header_rejects_non_legacy_file_shorter_than_the_opaque_envelope() {
    let tmp = TestDir::new("short-header");
    let path = tmp.path().join("truncated.dat");
    let envelope = [0; V2_ENVELOPE_LEN];
    fs::write(&path, &envelope[..V2_ENVELOPE_LEN - 1]).unwrap();
    assert!(matches!(
        inspect_header(&path),
        Err(VaultError::InvalidMagic)
    ));

    fs::write(&path, envelope).unwrap();
    assert!(matches!(
        inspect_header(&path),
        Err(VaultError::OpaqueHeader)
    ));
}

#[test]
fn opaque_file_roundtrip_uses_random_filename_and_private_header() {
    let tmp = TestDir::new("opaque");
    let name = "personal-notes.txt";
    let src = tmp.path().join(name);
    fs::write(&src, b"test contents").unwrap();

    let mut opts = LockOptions::new(src, fast_kdf());
    let vault_dir = tmp.path().join("vaults");
    opts.vault_dir = Some(vault_dir.clone());
    let vault = lock_path(&opts, "file password", None, |_| {})
        .unwrap()
        .output_path
        .unwrap();

    let outer_name = vault.file_stem().unwrap().to_str().unwrap();
    assert_eq!(vault.parent(), Some(vault_dir.as_path()));
    assert_eq!(vault.extension().unwrap(), "dat");
    assert_eq!(outer_name.len(), 12);
    assert!(outer_name.bytes().all(|c| c.is_ascii_hexdigit()));
    let raw = fs::read(&vault).unwrap();
    assert!(!raw.starts_with(b"VLCK"));
    assert!(!raw.windows(name.len()).any(|part| part == name.as_bytes()));
    assert!(matches!(
        inspect_header(&vault),
        Err(VaultError::OpaqueHeader)
    ));

    let inspection = inspect_vault(&vault, "file password", None, |_| {}).unwrap();
    assert_eq!(inspection.header.version, 2);
    assert_eq!(inspection.original_name, name);
    assert_eq!(inspection.total_plaintext_bytes, 13);
    let result = unlock_path(&UnlockOptions::new(vault), "file password", None, |_| {}).unwrap();
    assert_eq!(
        fs::read(result.output_path.unwrap()).unwrap(),
        b"test contents"
    );
}

#[test]
fn opaque_dual_layers_open_independently_and_authenticate_the_selected_layer() {
    let tmp = TestDir::new("layers");
    let decoy = tmp.path().join("decoy.txt");
    fs::write(&decoy, b"decoy").unwrap();
    let hidden = tmp.path().join("private");
    fs::create_dir(&hidden).unwrap();
    fs::write(hidden.join("memo.txt"), b"hidden").unwrap();
    let opts = LockOptions::new(decoy, fast_kdf());
    assert!(matches!(
        lock_dual_path(&opts, "same", &hidden, "same", None, |_| {}),
        Err(VaultError::InvalidHeader(_))
    ));
    let path = lock_dual_path(
        &opts,
        "decoy password",
        &hidden,
        "private password",
        None,
        |_| {},
    )
    .unwrap()
    .output_path
    .unwrap();

    let mut unlock = UnlockOptions::new(path.clone());
    let decoy_out = tmp.path().join("decoy-out");
    unlock.output_dir = Some(decoy_out.clone());
    unlock_path(&unlock, "decoy password", None, |_| {}).unwrap();
    assert_eq!(fs::read(decoy_out.join("decoy.txt")).unwrap(), b"decoy");
    assert_eq!(fs::read_dir(&decoy_out).unwrap().count(), 1);

    let hidden_out = tmp.path().join("hidden-out");
    unlock.output_dir = Some(hidden_out.clone());
    unlock_path(&unlock, "private password", None, |_| {}).unwrap();
    assert_eq!(
        fs::read(hidden_out.join("private/memo.txt")).unwrap(),
        b"hidden"
    );
    assert_eq!(fs::read_dir(&hidden_out).unwrap().count(), 1);
    assert!(matches!(
        inspect_vault(&path, "wrong password", None, |_| {}),
        Err(VaultError::AuthenticationFailed)
    ));

    let mut raw = fs::read(&path).unwrap();
    *raw.last_mut().unwrap() ^= 0x01;
    fs::write(&path, raw).unwrap();
    assert!(matches!(
        inspect_vault(&path, "private password", None, |_| {}),
        Err(VaultError::AuthenticationFailed)
    ));
}

#[test]
fn archive_depth_limit_matches_between_packing_listing_and_extraction() {
    let tmp = TestDir::new("depth");
    let root = tmp.path().join("root");
    let mut deepest = root.clone();
    for _ in 0..62 {
        deepest.push("d");
    }
    fs::create_dir_all(&deepest).unwrap();
    fs::write(deepest.join("a"), b"made it").unwrap();
    let opts = LockOptions::new(root.clone(), fast_kdf()).with_format(VaultFormat::LegacyV1);
    let vault = lock_path(&opts, "pw", None, |_| {})
        .unwrap()
        .output_path
        .unwrap();
    inspect_vault(&vault, "pw", None, |_| {}).unwrap();
    let mut unlock = UnlockOptions::new(vault);
    unlock.output_dir = Some(tmp.path().join("out"));
    let restored = unlock_path(&unlock, "pw", None, |_| {})
        .unwrap()
        .output_path
        .unwrap();
    assert_eq!(
        fs::read(
            restored
                .join(deepest.strip_prefix(&root).unwrap())
                .join("a")
        )
        .unwrap(),
        b"made it"
    );

    let one_deeper = deepest.join("d");
    fs::create_dir(&one_deeper).unwrap();
    fs::write(one_deeper.join("a"), b"too deep").unwrap();
    let mut opts = opts;
    opts.output = Some(tmp.path().join("too-deep.vlock"));
    assert!(matches!(
        lock_path(&opts, "pw", None, |_| {}),
        Err(VaultError::UnsafePath(_))
    ));
    assert!(!opts.output.as_ref().unwrap().exists());
    assert!(!has_leftover_temp(tmp.path()));
}

#[test]
fn failed_directory_commit_restores_previous_destination() {
    let tmp = TestDir::new("rollback");
    let dest = tmp.path().join("dest");
    fs::write(&dest, b"previous contents").unwrap();
    let staging = vaultlock::safety::TempDirGuard::create_in(tmp.path()).unwrap();
    assert!(
        staging
            .commit_entry(&staging.path().join("missing"), &dest, true)
            .is_err()
    );
    assert_eq!(fs::read(dest).unwrap(), b"previous contents");
    drop(staging);
    assert!(!has_leftover_temp(tmp.path()));
}
