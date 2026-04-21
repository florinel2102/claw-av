// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{ClawError, Result};
use std::{
    collections::HashMap,
    fs,
    hash::Hash,
    path::{Path, PathBuf},
    sync::{OnceLock, RwLock},
    time::SystemTime,
};

pub struct SharedResourceCache<K, V> {
    inner: OnceLock<RwLock<HashMap<K, V>>>,
}

impl<K, V> SharedResourceCache<K, V> {
    pub const fn new() -> Self {
        Self {
            inner: OnceLock::new(),
        }
    }
}

impl<K, V> SharedResourceCache<K, V>
where
    K: Eq + Hash,
{
    pub fn get_cloned(&self, key: &K, cache_name: &str) -> Result<Option<V>>
    where
        V: Clone,
    {
        let cache = self
            .inner
            .get_or_init(|| RwLock::new(HashMap::new()))
            .read()
            .map_err(|_| cache_poison_error(cache_name))?;

        Ok(cache.get(key).cloned())
    }

    pub fn insert(&self, key: K, value: V, cache_name: &str) -> Result<()> {
        let mut cache = self
            .inner
            .get_or_init(|| RwLock::new(HashMap::new()))
            .write()
            .map_err(|_| cache_poison_error(cache_name))?;

        cache.insert(key, value);
        Ok(())
    }

    pub fn remove(&self, key: &K, cache_name: &str) -> Result<()> {
        let mut cache = self
            .inner
            .get_or_init(|| RwLock::new(HashMap::new()))
            .write()
            .map_err(|_| cache_poison_error(cache_name))?;

        cache.remove(key);
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileStamp {
    pub exists: bool,
    pub modified: Option<SystemTime>,
    pub len: Option<u64>,
}

pub fn file_stamp(path: &Path) -> FileStamp {
    match fs::metadata(path) {
        Ok(metadata) => FileStamp {
            exists: true,
            modified: metadata.modified().ok(),
            len: Some(metadata.len()),
        },
        Err(_) => FileStamp {
            exists: false,
            modified: None,
            len: None,
        },
    }
}

pub fn sidecar_path(path: &Path, suffix: &str, fallback_file_name: &str) -> PathBuf {
    let file_name = path
        .file_name()
        .and_then(|value| value.to_str())
        .map(|value| format!("{value}-{suffix}"))
        .unwrap_or_else(|| format!("{fallback_file_name}-{suffix}"));

    path.with_file_name(file_name)
}

pub fn cache_poison_error(cache_name: &str) -> ClawError {
    ClawError::Database {
        path: PathBuf::from(format!("<{cache_name}>")),
        message: format!("{cache_name} poisoned"),
    }
}
