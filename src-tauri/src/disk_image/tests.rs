use super::*;
use crate::{cases, detections, evidence, investigation, jobs, platform, reports};
use std::io::{Cursor, Seek, SeekFrom};

fn prepare() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let case = cases::create_case(
        tmp.path().display().to_string(),
        "Image demo".into(),
        "Test".into(),
    )
    .unwrap();
    let folder = Path::new(&case.path).canonicalize().unwrap();
    (tmp, folder)
}
fn read(case: &Path, source: &Path) -> Result<Summary> {
    import_using(
        case,
        &case.join("EVIDENCE"),
        source,
        Options::default(),
        extract,
        &AtomicBool::new(false),
    )
}
#[test]
#[ignore = "tests/disk_image_sample.py with --fixtures"]
fn deleted_and_free() {
    let dir = PathBuf::from(std::env::var("VAMPHUNT_IMAGE_FIXTURES").unwrap());
    for file in ["Recovery.vmdk", "Recovery.dd"] {
        let (_tmp, case) = prepare();
        let source = dir.join(file);
        let original = fs::read(&source).unwrap();
        let image = import_using(
            &case,
            &case.join("EVIDENCE"),
            &source,
            Options {
                artifacts_only: false,
                deleted: true,
                unallocated: true,
            },
            extract,
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(original, fs::read(&source).unwrap());
        let root = case.join("EVIDENCE").join(&image.directory);
        let audit = fs::read_to_string(
            case.join("AUDIT")
                .join(format!("{}.files.jsonl", image.directory)),
        )
        .unwrap();
        let saved = summaries(&case).pop().unwrap();
        let c = &saved.volumes[0].recovery;
        println!("{} {}", file, serde_json::to_string(c).unwrap());
        let mut old = serde_json::to_value(&image).unwrap();
        old["volumes"][0]
            .as_object_mut()
            .unwrap()
            .remove("recovery");
        assert_eq!(
            serde_json::from_value::<Summary>(old).unwrap().volumes[0]
                .recovery
                .chunks,
            0
        );
        assert!(c.warnings.is_empty());
        assert_eq!((c.deleted_files, c.metadata_only), (1, 1));
        assert_eq!(c.free_bytes, (8192 - 106) * 512);
        assert_eq!(c.chunks, 1);
        assert!(audit.contains("_EUSED.TXT"));
        let mut deleted = false;
        for row in audit.lines() {
            let obj = serde_json::from_str::<serde_json::Value>(row).unwrap();
            let Some(name) = obj["path"].as_str() else {
                continue;
            };
            let bytes = fs::read(root.join(name)).unwrap();
            assert_eq!(obj["sha256"], format!("{:x}", Sha256::digest(&bytes)));
            match obj["recovery"]["method"].as_str() {
                Some("deleted") => {
                    assert!(name.ends_with("_OST.TXT"));
                    assert_eq!(bytes, b"VampHunt deleted marker\n");
                    deleted = true;
                }
                Some("unallocated") => {
                    assert_eq!(
                        bytes,
                        &fs::read(dir.join("Recovery.dd")).unwrap()[(2048 + 106) * 512..]
                    );
                }
                Some("carved") => {
                    assert!(name.ends_with(".png"));
                    assert_eq!(obj["recovery"]["disk_offset"], (2048 + 110) * 512 + 27);
                }
                _ => {}
            }
        }
        assert!(deleted);
        assert_eq!(c.carved, 1);
        let inv = evidence::inventory_evidence_blocking(crate::paths::display(&root)).unwrap();
        assert_eq!((inv.files, inv.artifacts.len()), (9, 5));
    }
}

#[test]
#[ignore = "VH_FS_IMAGES contains the verified filesystem images in docs/WORKFLOW_VALIDATION.md"]
fn mac_exfat_and_ntfs_data() {
    let dir = PathBuf::from(std::env::var("VH_FS_IMAGES").unwrap());
    for (file, kind) in [
        ("apfs.raw", "APFS"),
        ("hfsplus.raw", "HFS+"),
        ("exfat1.E01", "exFAT"),
        ("streams.img", "NTFS"),
    ] {
        let (_t, case) = prepare();
        let source = dir.join(file);
        let before = fs::read(&source).unwrap();
        let image = import_using(
            &case,
            &case.join("EVIDENCE"),
            &source,
            Options {
                deleted: true,
                unallocated: true,
                ..Default::default()
            },
            extract,
            &AtomicBool::new(false),
        )
        .unwrap();
        let v = &image.volumes[0];
        assert_eq!(v.filesystem, kind);
        assert!(v.recovery.free_bytes > 0);
        let data = case.join("EVIDENCE").join(&image.directory);
        let root = data.join(&v.folder);
        let audit = fs::read_to_string(
            case.join("AUDIT")
                .join(format!("{}.files.jsonl", image.directory)),
        )
        .unwrap();
        for line in audit.lines() {
            let obj: serde_json::Value = serde_json::from_str(line).unwrap();
            if let Some(digest) = obj["sha256"].as_str() {
                let bytes = fs::read(data.join(obj["path"].as_str().unwrap())).unwrap();
                assert_eq!(format!("{:x}", Sha256::digest(&bytes)), digest);
            }
        }
        match kind {
            "NTFS" => {
                assert_eq!(
                    fs::read(root.join("1000-bytes-file")).unwrap(),
                    vec![b'A'; 1000]
                );
                assert_eq!(fs::read(root.join("file-with-12345")).unwrap(), b"12345");
                let stream = audit
                    .lines()
                    .find(|line| line.contains("Zone.Identifier"))
                    .unwrap();
                let row: serde_json::Value = serde_json::from_str(stream).unwrap();
                assert_eq!(row["stream"]["record"], 65);
                assert_eq!(
                    fs::read(data.join(row["path"].as_str().unwrap())).unwrap(),
                    b"[ZoneTransfer]\r\nZoneId=3\r\n"
                );
            }
            "exFAT" => assert!(root.join("man/blkcalc.1").is_file()),
            _ => {
                assert_eq!(fs::read(root.join("a_directory/a_file")).unwrap().len(), 53);
                assert!(!root.join("a_link").exists());
            }
        }
        assert_eq!(fs::read(source).unwrap(), before);
    }
    let (_t, case) = prepare();
    assert!(read(&case, &dir.join("encrypted.img"))
        .err()
        .unwrap()
        .to_string()
        .contains("Encrypted APFS"));
}

#[test]
#[ignore = "VH_FS_IMAGES contains the generated NTFS fixtures"]
fn deleted_fragments_require_every_cluster_to_be_free() {
    let dir = PathBuf::from(std::env::var("VH_FS_IMAGES").unwrap());
    for (name, reused) in [("fragments.img", false), ("reused.img", true)] {
        let (_tmp, case) = prepare();
        let image = import_using(
            &case,
            &case.join("EVIDENCE"),
            &dir.join(name),
            Options {
                deleted: true,
                ..Default::default()
            },
            extract,
            &AtomicBool::new(false),
        )
        .unwrap();
        let audit = fs::read_to_string(
            case.join("AUDIT")
                .join(format!("{}.files.jsonl", image.directory)),
        )
        .unwrap();
        let row: serde_json::Value = serde_json::from_str(
            audit
                .lines()
                .find(|s| s.contains("1000-bytes-file"))
                .unwrap(),
        )
        .unwrap();
        if reused {
            assert!(row["skipped"].as_str().unwrap().contains("Reused"));
            assert!(row.get("path").is_none());
            assert_eq!(image.volumes[0].recovery.deleted_files, 0);
        } else {
            let path = case
                .join("EVIDENCE")
                .join(&image.directory)
                .join(row["path"].as_str().unwrap());
            assert_eq!(
                fs::read(path).unwrap(),
                [vec![b'a'; 512], vec![b'b'; 488]].concat()
            );
            assert_eq!(row["recovery"]["fragment_count"], 2);
            assert_eq!(
                row["recovery"]["fragments"],
                serde_json::json!([
                    {"file_offset":0,"volume_offset":3329 * 512,"bytes":512},
                    {"file_offset":512,"volume_offset":3338 * 512,"bytes":488}
                ])
            );
        }
    }
}

#[test]
fn compact_import_keeps_parser_inputs_and_companions() {
    let (tmp, case) = prepare();
    let mut disk = fat();
    {
        let fs = fatfs::FileSystem::new(Cursor::new(&mut disk), fatfs::FsOptions::new()).unwrap();
        let root = fs.root_dir();
        for (name, data) in [
            ("note.txt", "unrelated"),
            ("History", "SQLite format 3\0"),
            ("History-wal", "sidecar"),
        ] {
            root.create_file(name)
                .unwrap()
                .write_all(data.as_bytes())
                .unwrap();
        }
    }
    let source = tmp.path().join("compact.dd");
    fs::write(&source, disk).unwrap();
    let image = import_using(
        &case,
        &case.join("EVIDENCE"),
        &source,
        Options {
            artifacts_only: true,
            ..Default::default()
        },
        extract,
        &AtomicBool::new(false),
    )
    .unwrap();
    let root = case
        .join("EVIDENCE")
        .join(&image.directory)
        .join("Volume-01");
    assert!(root.join("etc/os-release").exists());
    assert_eq!(fs::read(root.join("History-wal")).unwrap(), b"sidecar");
    assert_eq!(
        fs::read(root.join("History")).unwrap(),
        b"SQLite format 3\0"
    );
    assert!(!root.join("note.txt").exists());
    assert_eq!(summaries(&case).pop().unwrap().deferred_files, 1);
    let stage = tempfile::Builder::new()
        .prefix(".vh-disk-")
        .tempdir_in(&case)
        .unwrap();
    fs::write(&source, fat()).unwrap();
    let request = Request {
        stage: stage.path().into(),
        source,
        scan: Some(image.parts),
        directory: image.directory,
        recovery: Options::default(),
    };
    assert!(extract(&request)
        .err()
        .unwrap()
        .to_string()
        .contains("no longer matches"));
    assert!(!stage.path().join("data").exists());
}

#[test]
fn carving_across_chunks_keeps_one_copy_and_respects_gaps() {
    use std::io::Cursor;
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    zip.start_file("note.txt", zip::write::SimpleFileOptions::default())
        .unwrap();
    zip.write_all(b"one").unwrap();
    let archive = zip.finish().unwrap().into_inner();
    let mut db = vec![0; 512];
    db[..16].copy_from_slice(b"SQLite format 3\0");
    db[16..18].copy_from_slice(&512u16.to_be_bytes());
    db[21..24].copy_from_slice(&[64, 32, 32]);
    db[31] = 1;
    db[100] = 13;
    let pdf = b"%PDF-1.7\nxref\n0 0\nstartxref\n9\n%%EOF";
    let jpg=b"\xff\xd8\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x11\x00\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00\x81\xff\x00\xff\xd9";
    let mut bmp = [0u8; 58];
    bmp[..2].copy_from_slice(b"BM");
    bmp[2] = 58;
    bmp[10] = 54;
    bmp[14] = 40;
    bmp[18] = 1;
    bmp[22] = 1;
    bmp[26] = 1;
    bmp[28] = 24;
    assert_eq!(carve::picture(&bmp), Some("image/bmp"));
    assert_eq!(carve::picture(jpg), Some("image/jpeg"));
    let gif = b"GIF89a\x01\0\x01\0\0\0\0\x2c\0\0\0\0\x01\0\x01\0\0\x02\x02\x44\x01\0\x3b";
    let wave = b"RIFF\x18\0\0\0WAVEfmt \x02\0\0\0\x01\0data\x02\0\0\0\x01\x01";
    for (ext, bytes) in [
        ("bmp", &bmp[..]),
        ("gif", &gif[..]),
        ("wav", &wave[..]),
        ("zip", archive.as_slice()),
        ("sqlite", &db[..]),
        ("pdf", &pdf[..]),
        ("jpg", &jpg[..]),
    ] {
        for cut in [1, bytes.len() / 2, bytes.len() - 1] {
            let mut carver = carve::Carver::default();
            let mut saved = Vec::new();
            let mut save = |offset: u64, kind: &str, data: &[u8]| {
                saved.push((offset, kind.to_owned(), data.to_vec()));
                Ok(())
            };
            carver.feed(400, &bytes[..cut], &mut save).unwrap();
            carver
                .feed(400 + cut as u64, &bytes[cut..], &mut save)
                .unwrap();
            carver
                .feed(400 + bytes.len() as u64, b"more", &mut save)
                .unwrap();
            assert_eq!(saved, vec![(400, ext.to_owned(), bytes.to_vec())]);
        }
        for half in [&bytes[..3], &bytes[3..]] {
            carve::Carver::default()
                .feed(0, half, |_, _, _| panic!("crossed a gap"))
                .unwrap();
        }
    }
    for malformed in [
        &b"PK\x03\x04oopsPK\x05\x06"[..],
        b"%PDF-1.6\n%%EOF",
        b"\xff\xd8\xff\xd9",
        b"\x89PNG\r\n\x1a\n\0\0\0\0IEND\0\0\0\0",
    ] {
        carve::Carver::default()
            .feed(0, malformed, |_, _, _| panic!("invalid object"))
            .unwrap();
    }
}

#[test]
fn free_space_rules_do_not_create_artifacts() {
    let tmp = tempfile::tempdir().unwrap();
    let folder = tmp.path().join("Unallocated/Volume-01");
    fs::create_dir_all(&folder).unwrap();
    fs::write(
        folder.join("offset-0000000000008000.vhfree"),
        b"SQLite format 3\0",
    )
    .unwrap();
    let inv = evidence::inventory_evidence_blocking(crate::paths::display(tmp.path())).unwrap();
    assert_eq!(inv.files, 1);
    assert!(inv.artifacts.is_empty());
    assert_eq!(inv.profile.system, platform::System::Unknown);
}

#[test]
#[ignore = "tests/disk_containers.py and disk_image_sample.py --fixtures"]
fn virtual_disk_containers() {
    let dir = PathBuf::from(std::env::var("VAMPHUNT_IMAGE_FIXTURES").unwrap());
    let expected = fs::read(dir.join("Recovery.dd")).unwrap();
    for (name, count) in [
        ("Fixed.vhd", 1),
        ("Dynamic.vhd", 1),
        ("Child.avhd", 2),
        ("Fixed.vhdx", 1),
        ("Dynamic.vhdx", 1),
        ("Child.avhdx", 2),
        ("Child.vmdk", 2),
        ("External.vmdk", 5),
    ]
    .into_iter()
    .chain(
        [
            ("HyperV.vhd", 1),
            ("HyperV.vhdx", 1),
            ("Checkpoint.vhd", 2),
            ("Checkpoint.vhdx", 2),
        ]
        .into_iter()
        .filter(|(name, _)| dir.join(name).is_file()),
    ) {
        let (_tmp, case) = prepare();
        let path = dir.join(name);
        let mut inputs = source::Inputs::new(&path).unwrap();
        let mut view = inputs
            .open(&path, &case)
            .unwrap_or_else(|e| panic!("{name} {e}"));
        let mut data = Vec::new();
        view.reader.read_to_end(&mut data).unwrap();
        assert_eq!(data.len(), expected.len(), "{name}");
        assert_eq!(
            data.iter().zip(&expected).position(|(a, b)| a != b),
            None,
            "{name}"
        );
        let image = import_using(
            &case,
            &case.join("EVIDENCE"),
            &path,
            Options {
                artifacts_only: false,
                deleted: true,
                unallocated: true,
            },
            extract,
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(image.parts.len(), count, "{name}");
        assert_eq!(image.files, 9);
        for part in &image.parts {
            let bytes = fs::read(dir.join(&part.name)).unwrap();
            assert_eq!(part.sha256, format!("{:x}", Sha256::digest(&bytes)));
        }
        assert_eq!(summaries(&case).pop().unwrap().parts.len(), count);
        println!("{name} matched all {} bytes", data.len());
    }
}

#[test]
#[ignore = "tests/disk_image_sample.py --fixtures"]
fn ewf_containers() {
    use ewf_image::{EwfWriter, WriteCompression, WriteFormat, WriteOptions};
    let dir = PathBuf::from(std::env::var("VAMPHUNT_IMAGE_FIXTURES").unwrap());
    let expected = fs::read(dir.join("Recovery.dd")).unwrap();
    let hash = format!("{:x}", Sha256::digest(&expected));
    for (name, format, compression, split) in [
        (
            "Single.E01",
            WriteFormat::Ewf1Physical,
            WriteCompression::Zlib,
            false,
        ),
        (
            "Segments.E01",
            WriteFormat::Ewf1Physical,
            WriteCompression::None,
            true,
        ),
        (
            "Modern.Ex01",
            WriteFormat::Ewf2Physical,
            WriteCompression::Zlib,
            false,
        ),
        (
            "Mismatch.E01",
            WriteFormat::Ewf1Physical,
            WriteCompression::Zlib,
            false,
        ),
    ] {
        let (tmp, case) = prepare();
        let file = tmp.path().join(name);
        let mut writer = EwfWriter::create(
            &file,
            WriteOptions {
                format,
                compression,
                metadata: ewf_image::EwfMetadata {
                    case_number: Some("VampHunt-Demo".into()),
                    description: Some("Synthetic disk recovery sample".into()),
                    ..Default::default()
                },
                maximum_segment_size: split.then_some(1572864),
                compression_values: ewf_image::WriteCompressionValues {
                    empty_block: !split,
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();
        let wrong = name.starts_with("Mismatch");
        // Known reference digest of the deterministic Recovery.dd sample.
        writer
            .set_md5_hash(if wrong {
                [33; 16]
            } else {
                0x127dc392966dbeb7f40d120292464a66u128.to_be_bytes()
            })
            .unwrap();
        writer.write_all(&expected).unwrap();
        let parts = writer.finish().unwrap().segment_paths;
        // A preview opens segment metadata without claiming acquisition verification.
        {
            let mut source = source::Inputs::new(&file).unwrap();
            let preview = source.preview(&file).unwrap();
            assert!(source.verification.is_none());
            let disk = layout::Disk::inspect(preview, true).unwrap();
            let mut bytes = [0; 512];
            disk.view(0).read_exact(&mut bytes).unwrap();
            assert_eq!(bytes.as_slice(), &expected[1048576..1048576 + 512]);
        }
        if wrong {
            assert!(read(&case, &file)
                .err()
                .unwrap()
                .to_string()
                .contains("verification failed"));
            assert!(summaries(&case).is_empty());
            continue;
        }
        assert_eq!(parts.len() > 1, split);
        let image = import_using(
            &case,
            &case.join("EVIDENCE"),
            &file,
            Options {
                artifacts_only: false,
                deleted: true,
                unallocated: true,
            },
            extract,
            &AtomicBool::new(false),
        )
        .unwrap_or_else(|e| panic!("{name} {e}"));
        assert_eq!(image.files, 9);
        assert_eq!(image.parts.len(), parts.len());
        let checked = image.verification.unwrap();
        assert_eq!(checked.media_sha256, hash);
        assert_eq!(checked.embedded_match, Some(true));
        println!("{name} verified {} parts", parts.len());
        if let Some(dst) = std::env::var_os("VAMPHUNT_SAMPLE_OUTPUT") {
            for p in &parts {
                let dest = Path::new(&dst).join(p.file_name().unwrap());
                if !dest.exists() {
                    fs::copy(p, dest).unwrap();
                }
            }
        }
        if split {
            let later = evidence::import_evidence_blocking(
                crate::paths::display(&case),
                crate::paths::display(&parts[1]),
            );
            assert!(later.err().unwrap().contains("first .E01"));
            let last = parts.last().unwrap();
            let moved = tmp.path().join("removed");
            fs::rename(last, &moved).unwrap();
            assert!(
                read(&case, &file).is_err(),
                "Incomplete EWF set was accepted"
            );
            fs::rename(&moved, last).unwrap();
            fs::remove_file(&parts[1]).unwrap();
            assert!(read(&case, &file).is_err());
            assert_eq!(summaries(&case).len(), 1);
        }
    }
}

#[test]
fn ewf_reports_unreadable_sectors_even_when_hashes_match() {
    use ewf_image::{EwfWriter, WriteOptions};
    let (tmp, case) = prepare();
    let path = tmp.path().join("Faults.E01");
    let data = fat();
    let mut writer = EwfWriter::create(&path, WriteOptions::default()).unwrap();
    writer.append_acquisition_error(1250, 3).unwrap();
    writer.write_all(&data).unwrap();
    writer.finish().unwrap();
    let mut summary = read(&case, &path).unwrap();
    let verified = summary.verification.as_ref().unwrap();
    assert_eq!(verified.acquisition_errors, 3);
    // EwfWriter stores the computed reference digests automatically.
    assert_eq!(verified.embedded_match, Some(true));
    assert_eq!(
        verified.media_sha256,
        format!("{:x}", Sha256::digest(&data))
    );
    let mut legacy = serde_json::to_value(&summary).unwrap();
    for key in ["parts", "verification"] {
        legacy.as_object_mut().unwrap().remove(key);
    }
    let legacy: Summary = serde_json::from_value(legacy).unwrap();
    assert!(legacy.parts.is_empty() && legacy.verification.is_none());
    let html = reports::disk_imports(&case);
    assert!(html.contains("3 sectors unreadable at acquisition"));
    assert!(html.contains("Acquisition hashes matched"));
    // Reports for collections without a stored hash must say so explicitly.
    summary.verification.as_mut().unwrap().embedded_match = None;
    fs::write(
        case.join("AUDIT")
            .join(format!("{}.json", summary.directory)),
        serde_json::to_vec(&summary).unwrap(),
    )
    .unwrap();
    let html = reports::disk_imports(&case);
    assert!(html.contains("No acquisition hash stored"));
    assert!(!html.contains("Acquisition hashes matched"));
}

#[test]
fn invalid_vmware_dependencies_are_never_published() {
    let (tmp, case) = prepare();
    let base = tmp.path().join("base.vmdk");
    let delta = tmp.path().join("snap.vmdk");
    let raw = tmp.path().join("base-flat.vmdk");
    fs::write(&raw, fat()).unwrap();
    fs::write(&base,"# Disk DescriptorFile\nCID=12345678\nparentCID=ffffffff\nRW 4096 FLAT \"base-flat.vmdk\" 0\n").unwrap();
    for (id, parent, err) in [
        ("12345678", "missing.vmdk", "Missing"),
        ("01234567", "base.vmdk", "does not match"),
        ("12345678", "snap.vmdk", "circular"),
        ("12345678", "../not-local.vmdk", "Missing"),
    ] {
        fs::write(&delta,format!("# Disk DescriptorFile\nCID=abcd1234\nparentCID={id}\nparentFileNameHint=\"{parent}\"\nRW 4096 ZERO\n")).unwrap();
        let reason = read(&case, &delta).err().unwrap().to_string();
        assert!(reason.contains(err), "{reason}");
    }
    assert!(summaries(&case).is_empty());
    assert_eq!(fs::read_dir(case.join("EVIDENCE")).unwrap().count(), 0);
}

#[test]
#[ignore = "tests/disk_containers.py and disk_image_sample.py --fixtures"]
fn snapshot_parent_identity_and_explicit_zero() {
    let dir = PathBuf::from(std::env::var("VAMPHUNT_IMAGE_FIXTURES").unwrap());
    let (tmp, case) = prepare();
    for name in ["Base.vhd", "Base.vhdx", "Demo.vmdk"] {
        fs::copy(dir.join(name), tmp.path().join(name)).unwrap();
    }
    for (name, magic) in [
        (
            "Child.avhd",
            uuid::Uuid::parse_str("04b39da0-1cfc-4000-a20f-4ad310382041")
                .unwrap()
                .as_bytes()
                .to_vec(),
        ),
        (
            "Child.avhdx",
            "04b39da0-1cfc"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect(),
        ),
    ] {
        let mut data = fs::read(dir.join(name)).unwrap();
        let i = data.windows(magic.len()).position(|b| b == magic).unwrap();
        data[i] ^= 1;
        if name == "Child.avhd" {
            let header = &mut data[512..1536];
            header[36..40].fill(0);
            let sum = !header.iter().map(|x| u32::from(*x)).sum::<u32>();
            header[36..40].copy_from_slice(&sum.to_be_bytes());
        }
        let path = tmp.path().join(name);
        fs::write(&path, data).unwrap();
        let reason = read(&case, &path).err().unwrap().to_string();
        assert!(reason.contains("parent disk ID"), "{reason}");
    }
    assert!(summaries(&case).is_empty());
    let child = tmp.path().join("Child.vmdk");
    let mut bytes = fs::read(dir.join("Child.vmdk")).unwrap();
    // Moved snapshot, old parent filename. Never open the supplied absolute path.
    let desc = String::from_utf8(bytes[512..11 * 512].to_vec()).unwrap();
    let moved = desc.replace("Demo.vmdk", r"Z:\old\Demo.vmdk");
    bytes[512..11 * 512].copy_from_slice(&moved.as_bytes()[..10 * 512]);
    bytes[4..8].copy_from_slice(&2u32.to_le_bytes());
    bytes[8..12].copy_from_slice(&5u32.to_le_bytes());
    bytes[12 * 512..12 * 512 + 4].copy_from_slice(&1u32.to_le_bytes());
    fs::write(&child, bytes).unwrap();
    let mut inputs = source::Inputs::new(&child).unwrap();
    let mut view = inputs.open(&child, &case).unwrap();
    let mut actual = Vec::new();
    view.reader.read_to_end(&mut actual).unwrap();
    let mut expected = fs::read(dir.join("Recovery.dd")).unwrap();
    assert_ne!(expected[510], 0);
    expected[..65536].fill(0);
    assert_eq!(actual.len(), expected.len());
    assert_eq!(actual.iter().zip(&expected).position(|(a, b)| a != b), None);
}

pub(super) fn fat() -> Vec<u8> {
    let mut raw = vec![0; 2 * 1024 * 1024];
    fatfs::format_volume(Cursor::new(&mut raw), fatfs::FormatVolumeOptions::new()).unwrap();
    {
        let fs = fatfs::FileSystem::new(Cursor::new(&mut raw), fatfs::FsOptions::new()).unwrap();
        let root = fs.root_dir();
        let etc = root.create_dir("etc").unwrap();
        etc.create_file("os-release")
            .unwrap()
            .write_all(b"ID=debian\n")
            .unwrap();
        root.create_file("NUL.txt")
            .unwrap()
            .write_all(b"ignored")
            .unwrap();
    }
    raw
}

#[test]
fn unsafe_names_are_never_materialized() {
    for name in [
        "",
        "..",
        ".",
        "../a",
        "C:evil",
        "foo\\bar",
        "con.txt",
        "NUL",
        "Lpt1.doc",
        "com².exe",
        "foo.",
        "a ",
        "x:y",
        "test\n",
    ] {
        assert!(!extract::safe_name(name), "{name:?}")
    }
    for name in ["README", "$MFT", ".ssh", "用户 1", "Example.exe", "company"] {
        assert!(extract::safe_name(name))
    }
}
#[test]
fn raw_volume_is_read_only_with_hash_and_skip_log() {
    let (tmp, case) = prepare();
    let path = tmp.path().join("image.img");
    let bytes = fat();
    fs::write(&path, &bytes).unwrap();
    let image = read(&case, &path).unwrap();
    assert_eq!(image.sha256, format!("{:x}", Sha256::digest(&bytes)));
    assert_eq!(fs::read(&path).unwrap(), bytes);
    assert_eq!(image.files, 1);
    assert_eq!(image.volumes[0].skipped, 1);
    let record =
        fs::read_to_string(case.join(format!("AUDIT/{}.files.jsonl", image.directory))).unwrap();
    assert!(
        record.contains("NUL.txt")
            && record.contains(&format!("{:x}", Sha256::digest(b"ID=debian\n")))
    );
    let mut disk = layout::Disk::open(
        source::Inputs::new(&path)
            .unwrap()
            .open(&path, tmp.path())
            .unwrap(),
    )
    .unwrap()
    .view(0);
    assert!(disk.write_all(b"x").is_err());
    assert!(disk.seek(SeekFrom::End(1)).is_err());
    disk.seek(SeekFrom::End(-1)).unwrap();
    assert_eq!(disk.read(&mut [0; 16]).unwrap(), 1);
}
#[test]
fn cancellation_does_not_publish_staged_data() {
    let (tmp, case) = prepare();
    let path = tmp.path().join("image.img");
    fs::write(&path, fat()).unwrap();
    let result = import_using(
        &case,
        &case.join("EVIDENCE"),
        &path,
        Options::default(),
        extract,
        &AtomicBool::new(true),
    );
    assert!(result.err().unwrap().to_string().contains("stopped"));
    assert!(summaries(&case).is_empty());
    assert_eq!(fs::read_dir(case.join("EVIDENCE")).unwrap().count(), 0);
    assert!(!fs::read_dir(case)
        .unwrap()
        .flatten()
        .any(|p| p.file_name().to_string_lossy().starts_with(".vh-disk-")));
}
#[test]
fn malformed_disks_and_descriptors_are_rejected() {
    let (tmp, case) = prepare();
    let mut raw = vec![0; 4096];
    raw[510..512].copy_from_slice(&[85, 170]);
    raw[450] = 7;
    raw[454] = 5;
    raw[458] = 8;
    let path = tmp.path().join("invalid.raw");
    fs::write(&path, raw).unwrap();
    assert!(read(&case, &path)
        .err()
        .unwrap()
        .to_string()
        .contains("outside"));
    let desc = tmp.path().join("external.vmdk");
    fs::write(
        &desc,
        b"# Disk DescriptorFile\nRW 128 FLAT \"../../other.img\" 0\n"
            .iter()
            .copied()
            .chain([0; 512])
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert!(read(&case, &desc)
        .err()
        .unwrap()
        .to_string()
        .contains("outside"));
    let data = tmp.path().join("unknown.dd");
    fs::write(&data, [0; 512]).unwrap();
    assert!(read(&case, &data)
        .err()
        .unwrap()
        .to_string()
        .contains("No supported filesystem"));
    assert!(summaries(&case).is_empty());
}
#[test]
fn gpt_checksums_and_unsupported_partitions() {
    let (tmp, case) = prepare();
    let volume = fat();
    let mut disk = vec![0; volume.len() + 1024 * 1024];
    disk[510..512].copy_from_slice(&[85, 170]);
    disk[450] = 0xee;
    disk[512..520].copy_from_slice(b"EFI PART");
    disk[524] = 92;
    disk[536] = 1;
    disk[552] = 34;
    disk[584] = 2;
    disk[592] = 4;
    disk[596] = 128;
    let last = disk.len() as u64 / 512 - 34;
    disk[560..568].copy_from_slice(&last.to_le_bytes());
    for (i, a, b) in [
        (1024, 64u64, 127u64),
        (1152, 128, 128 + volume.len() as u64 / 512 - 1),
    ] {
        disk[i] = 1;
        disk[i + 32..i + 40].copy_from_slice(&a.to_le_bytes());
        disk[i + 40..i + 48].copy_from_slice(&b.to_le_bytes());
    }
    disk[64 * 512 + 3..64 * 512 + 11].copy_from_slice(b"-FVE-FS-");
    disk[128 * 512..128 * 512 + volume.len()].copy_from_slice(&volume);
    let crc = crc32fast::hash(&disk[1024..1536]);
    disk[600..604].copy_from_slice(&crc.to_le_bytes());
    let crc = crc32fast::hash(&disk[512..604]);
    disk[528..532].copy_from_slice(&crc.to_le_bytes());
    let path = tmp.path().join("gpt.dd");
    fs::write(&path, &disk).unwrap();
    let info = read(&case, &path).unwrap();
    assert_eq!(info.layout, "GPT");
    assert_eq!(info.volumes[0].filesystem, "BitLocker");
    assert!(info.volumes[0].issue.is_some());
    assert_eq!(info.volumes[1].offset, 65536);
    assert_eq!(info.volumes[1].files, 1);
    disk[1024] ^= 1;
    fs::write(&path, &disk).unwrap();
    assert!(read(&case, &path)
        .err()
        .unwrap()
        .to_string()
        .contains("checksum"));
    assert_eq!(summaries(&case).len(), 1);
}

#[test]
#[ignore = "set VAMPHUNT_IMAGE_FIXTURES to tests/disk_image_sample.py output with --fixtures"]
fn vmdk_to_event_explorer_rules_and_report() {
    let dir = PathBuf::from(std::env::var("VAMPHUNT_IMAGE_FIXTURES").unwrap());
    for file in [
        "Demo.vmdk",
        "compressed.vmdk",
        "Demo.dd",
        "single.img",
        "Recovery.vmdk",
        "External.vmdk",
        "Child.avhd",
        "Child.avhdx",
    ] {
        let (_tmp, case) = prepare();
        let source = dir.join(file);
        let recovery = matches!(
            file,
            "Recovery.vmdk" | "External.vmdk" | "Child.avhd" | "Child.avhdx"
        );
        let image = import_using(
            &case,
            &case.join("EVIDENCE"),
            &source,
            Options {
                artifacts_only: false,
                deleted: recovery,
                unallocated: recovery,
            },
            extract,
            &AtomicBool::new(false),
        )
        .unwrap();
        let case_path = crate::paths::display(&case);
        let path = crate::paths::display(&case.join("EVIDENCE").join(&image.directory));
        let mut inv = evidence::inventory_evidence_blocking(path.clone()).unwrap();
        inv.disk_image = summaries(&case).pop();
        assert_eq!(inv.profile.system, platform::System::Linux);
        assert_eq!(
            (inv.files, inv.artifacts.len()),
            (if recovery { 9 } else { 6 }, 5)
        );
        evidence::save_inventory(&case_path, &path, &inv).unwrap();
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let parser = root.join("binaries/vamparser-x86_64-pc-windows-msvc.exe");
        for item in inv.artifacts {
            let job = jobs::run_parser_blocking(
                case_path.clone(),
                path.clone(),
                item.path,
                parser.display().to_string(),
                item.parser,
            )
            .unwrap();
            assert_eq!(job.status, "completed", "{}", job.stderr);
        }
        let restored = evidence::restore_evidence_blocking(case_path.clone())
            .unwrap()
            .unwrap()
            .inventory
            .unwrap();
        let saved_image = restored.disk_image.unwrap();
        assert_eq!(saved_image.sha256, image.sha256);
        assert_eq!(saved_image.parts.len(), image.parts.len());
        assert_eq!(restored.artifacts.len(), 5);
        let rows =
            investigation::timeline_events(case_path.clone(), "192.0.2.7".into(), 100).unwrap();
        assert_eq!(rows.len(), 4);
        let record = investigation::event_source_record(case_path.clone(), rows[0].id).unwrap();
        assert_eq!(record.fields["remote_ip"], "192.0.2.7");
        let rules = root.parent().unwrap().join("rules");
        assert_eq!(
            detections::run_correlation_scan_at_root(&rules, &case_path).unwrap(),
            2
        );
        let html = fs::read_to_string(
            reports::generate_html_report(case_path, vec![], vec![], None).unwrap(),
        )
        .unwrap();
        for expected in ["VH-LNX-002", "VH-LNX-003", "Volume-01", file, &image.sha256] {
            assert!(html.contains(expected), "{expected}")
        }
        for part in image.parts.iter().skip(1) {
            assert!(html.contains(&part.name) && html.contains(&part.sha256));
        }
        if recovery {
            assert!(html.contains("Deleted files recovered") && html.contains("Unallocated space"));
            assert!(!html.contains("excludes unallocated"));
        }
        println!("{file} passed");
    }
}
#[test]
#[ignore = "external NTFS and ext4 crate test fixtures"]
fn filesystem_fixtures() {
    let dir = PathBuf::from(std::env::var("VAMPHUNT_IMAGE_FIXTURES").unwrap());
    for name in [
        "testfs1.img",
        "ext4.vmdk",
        "all-types.img",
        "all-types-32.img",
    ] {
        let (_tmp, case) = prepare();
        let image = import_using(
            &case,
            &case.join("EVIDENCE"),
            &dir.join(name),
            Options {
                artifacts_only: false,
                deleted: true,
                unallocated: name != "ext4.vmdk",
            },
            extract,
            &AtomicBool::new(false),
        )
        .unwrap();
        let c = &image.volumes[0].recovery;
        println!("{name} {}", serde_json::to_string(c).unwrap());
        assert!(c.warnings.is_empty());
        if name != "ext4.vmdk" {
            assert!(c.free_bytes > 0);
        }
        let root = case
            .join("EVIDENCE")
            .join(image.directory)
            .join("Volume-01");
        println!(
            "{} {} files, {} skipped",
            name, image.files, image.volumes[0].skipped
        );
        if name == "testfs1.img" {
            assert!(root.join("$MFT").is_file());
            assert_eq!(
                fs::read(root.join("1000-bytes-file")).unwrap(),
                b"12345".repeat(200)
            );
            assert!(root.join("many_subdirs/512").is_dir());
        } else {
            assert_eq!(
                fs::read(root.join("home/faux/hello.txt")).unwrap(),
                b"Hello, world!\n"
            );
            assert!(!root.join("nonsense-symlink-file").exists());
            assert!(image.files > 0);
            assert!(image.volumes[0].skipped > 0);
        }
    }
}
