// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_core::infra::cache::{FileStamp, SharedResourceCache, file_stamp, sidecar_path};
use claw_scanner::api::{
    AppConfig, IocDatabase, Sha256SignatureRecord, SignatureDatabase, SignatureSource,
    load_ioc_database,
};
use claw_store::api::{self, StoredSha256Signature};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureImportResult {
    pub source_path: String,
    pub imported_sha256_count: usize,
    pub replaced_sha256_count: usize,
}

#[derive(Debug, Clone)]
struct CachedActiveSignatureDatabase {
    fingerprint: SignatureStoreFingerprint,
    database: Option<IocDatabase>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SignatureStoreFingerprint {
    db: FileStamp,
    wal: FileStamp,
}

static ACTIVE_SIGNATURE_CACHE: SharedResourceCache<PathBuf, CachedActiveSignatureDatabase> =
    SharedResourceCache::new();

pub(crate) fn import_signature_database_with_config(
    path: &Path,
    config: &AppConfig,
) -> crate::Result<SignatureImportResult> {
    let database = load_ioc_database(path)?;
    let source_path = database.source_path().to_owned();

    let replaced_sha256_count = api::load_sha256_signatures(&source_path, config)
        .map(|records| records.len())
        .unwrap_or_default();

    let records = database
        .sha256_signatures()
        .iter()
        .map(|record| StoredSha256Signature {
            source_path: source_path.clone(),
            sha256: record.sha256().to_owned(),
            source_line: record.source_line(),
        })
        .collect::<Vec<_>>();

    api::replace_sha256_signatures(&source_path, &records, config)?;
    invalidate_active_signature_cache(config)?;

    Ok(SignatureImportResult {
        source_path,
        imported_sha256_count: records.len(),
        replaced_sha256_count,
    })
}

pub(crate) fn resolve_signature_database_with_config(
    path: &Path,
    config: &AppConfig,
) -> crate::Result<IocDatabase> {
    let source_path = normalize_signature_source_path(path)?;
    let records = api::load_sha256_signatures(&source_path, config)?;

    if !records.is_empty() {
        return Ok(build_database_from_records(source_path, records));
    }

    import_signature_database_with_config(path, config)?;
    load_signature_database_with_config(path, config)
}

pub(crate) fn load_active_signature_database_with_config(
    config: &AppConfig,
) -> crate::Result<Option<IocDatabase>> {
    let db_path = claw_store::sqlite::connection::store_db_path(config)?;
    let fingerprint = signature_store_fingerprint(&db_path);

    if let Some(database) = read_cached_active_signature_database(&db_path, &fingerprint)? {
        return Ok(database);
    }

    if !fingerprint.db.exists {
        write_cached_active_signature_database(db_path, fingerprint, None)?;
        return Ok(None);
    }

    let records = api::load_all_sha256_signatures(config)?;
    let database = (!records.is_empty())
        .then(|| build_database_from_records(String::from("local signature store"), records));

    write_cached_active_signature_database(db_path, fingerprint, database.clone())?;
    Ok(database)
}

pub(crate) fn load_signature_database_with_config(
    path: &Path,
    config: &AppConfig,
) -> crate::Result<IocDatabase> {
    let source_path = normalize_signature_source_path(path)?;
    let records = api::load_sha256_signatures(&source_path, config)?;
    Ok(build_database_from_records(source_path, records))
}

fn normalize_signature_source_path(path: &Path) -> crate::Result<String> {
    fs::canonicalize(path)
        .map(|normalized_path| normalized_path.display().to_string())
        .map_err(|source| claw_scanner::ClawError::Io {
            path: PathBuf::from(path),
            source,
        })
}

fn build_database_from_records(
    source_path: String,
    records: Vec<StoredSha256Signature>,
) -> IocDatabase {
    let database = SignatureDatabase::from_sha256_records(
        SignatureSource::new(source_path),
        records
            .into_iter()
            .map(|record| {
                Sha256SignatureRecord::new(record.source_path, record.sha256, record.source_line)
            })
            .collect(),
    );

    IocDatabase::from_signature_database(database)
}

fn read_cached_active_signature_database(
    db_path: &Path,
    fingerprint: &SignatureStoreFingerprint,
) -> crate::Result<Option<Option<IocDatabase>>> {
    Ok(ACTIVE_SIGNATURE_CACHE
        .get_cloned(&db_path.to_path_buf(), "active-signature-cache")?
        .and_then(|cached| (cached.fingerprint == *fingerprint).then(|| cached.database)))
}

fn write_cached_active_signature_database(
    db_path: PathBuf,
    fingerprint: SignatureStoreFingerprint,
    database: Option<IocDatabase>,
) -> crate::Result<()> {
    ACTIVE_SIGNATURE_CACHE.insert(
        db_path,
        CachedActiveSignatureDatabase {
            fingerprint,
            database,
        },
        "active-signature-cache",
    )
}

fn invalidate_active_signature_cache(config: &AppConfig) -> crate::Result<()> {
    let db_path = claw_store::sqlite::connection::store_db_path(config)?;
    ACTIVE_SIGNATURE_CACHE.remove(&db_path, "active-signature-cache")
}

fn signature_store_fingerprint(db_path: &Path) -> SignatureStoreFingerprint {
    SignatureStoreFingerprint {
        db: file_stamp(db_path),
        wal: file_stamp(&sidecar_path(db_path, "wal", "store.db")),
    }
}
