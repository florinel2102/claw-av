// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::{decrypt_container_to_path, encrypt_file_to_container, read_container_header};
use crate::{
    ClawError,
    infra::{hashing, key_store},
};
use std::fs;
use tempfile::tempdir;

#[test]
fn roundtrips_encrypted_container_and_reads_header() {
    let temp_dir = tempdir().expect("temporary directory");
    let quarantine_root = temp_dir.path().join("quarantine");
    let source_path = temp_dir.path().join("payload.bin");
    let container_path = quarantine_root.join("payload.clawq");
    let restored_path = temp_dir.path().join("restored.bin");
    let artifact_id = "artifact-1";
    let payload = b"hello from claw quarantine";
    let sha256 = hashing::hash_bytes_sha256(payload);

    fs::write(&source_path, payload).expect("write source payload");
    let key = key_store::load_or_create_master_key(&quarantine_root).expect("master key");
    encrypt_file_to_container(&source_path, &container_path, artifact_id, &sha256, &key)
        .expect("encrypt container");

    let header = read_container_header(&container_path).expect("read header");
    assert_eq!(header.artifact_id, artifact_id);
    assert_eq!(header.original_size, payload.len() as u64);
    assert_eq!(header.original_sha256, sha256);

    decrypt_container_to_path(&container_path, &restored_path, artifact_id, &sha256, &key)
        .expect("decrypt container");
    assert_eq!(fs::read(&restored_path).expect("restored bytes"), payload);
}

#[test]
fn rejects_invalid_container_magic() {
    let temp_dir = tempdir().expect("temporary directory");
    let container_path = temp_dir.path().join("broken.clawq");
    let mut bytes = vec![0u8; 128];
    bytes[..6].copy_from_slice(b"NOTQ1!");
    fs::write(&container_path, bytes).expect("write invalid container");

    let error = read_container_header(&container_path).expect_err("invalid magic should fail");
    match error {
        ClawError::QuarantineFormat { message, .. } => {
            assert!(message.contains("invalid quarantine container magic"));
        }
        other => panic!("expected quarantine format error, got {other}"),
    }
}

#[test]
fn rejects_truncated_container() {
    let temp_dir = tempdir().expect("temporary directory");
    let quarantine_root = temp_dir.path().join("quarantine");
    let source_path = temp_dir.path().join("payload.bin");
    let container_path = quarantine_root.join("payload.clawq");
    let artifact_id = "artifact-1";
    let payload = b"hello from claw quarantine";
    let sha256 = hashing::hash_bytes_sha256(payload);

    fs::write(&source_path, payload).expect("write source payload");
    let key = key_store::load_or_create_master_key(&quarantine_root).expect("master key");
    encrypt_file_to_container(&source_path, &container_path, artifact_id, &sha256, &key)
        .expect("encrypt container");

    let bytes = fs::read(&container_path).expect("container bytes");
    fs::write(&container_path, &bytes[..16]).expect("write truncated container");

    let error =
        read_container_header(&container_path).expect_err("truncated container should fail");
    match error {
        ClawError::QuarantineFormat { message, .. } => {
            assert!(
                message.contains("container is too small")
                    || message.contains("container is missing")
            );
        }
        other => panic!("expected quarantine format error, got {other}"),
    }
}
