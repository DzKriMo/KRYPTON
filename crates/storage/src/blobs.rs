use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use krypton_domain::BlobId;

/// Stores each blob as a file under `blobs/<first two hex chars>/<id>`.
/// Paths are derived from typed ids only, never from user input.
#[derive(Debug)]
pub struct BlobStore {
    root: PathBuf,
}

impl BlobStore {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    fn path(&self, id: BlobId) -> PathBuf {
        let name = id.as_uuid().simple().to_string();
        self.root.join(&name[..2]).join(name)
    }

    pub fn put(&self, bytes: &[u8]) -> io::Result<BlobId> {
        let id = BlobId::new();
        let path = self.path(id);
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        write_atomically(&path, bytes)?;
        Ok(id)
    }

    pub fn get(&self, id: BlobId) -> io::Result<Vec<u8>> {
        fs::read(self.path(id))
    }

    /// Deletes a blob and returns how many bytes it held. A blob that is
    /// already gone counts as zero.
    pub fn remove(&self, id: BlobId) -> io::Result<u64> {
        let path = self.path(id);
        match fs::metadata(&path) {
            Ok(meta) => {
                fs::remove_file(&path)?;
                Ok(meta.len())
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(e),
        }
    }

    /// Every file under the blob folder: stored blobs by id, and anything
    /// else (half-written temporary files, stray files) by path.
    pub fn list(&self) -> io::Result<Vec<(Option<BlobId>, PathBuf, u64)>> {
        let mut out = Vec::new();
        let Ok(shards) = fs::read_dir(&self.root) else {
            return Ok(out);
        };
        for shard in shards {
            let shard = shard?.path();
            if !shard.is_dir() {
                continue;
            }
            for entry in fs::read_dir(&shard)? {
                let entry = entry?;
                let path = entry.path();
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                let id = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .filter(|n| n.len() == 32 && n.bytes().all(|b| b.is_ascii_hexdigit()))
                    .and_then(|n| n.parse::<BlobId>().ok());
                out.push((id, path, size));
            }
        }
        Ok(out)
    }

    /// Deletes a file found by [`BlobStore::list`]. Only paths inside the
    /// blob folder are touched.
    pub fn remove_path(&self, path: &Path) -> io::Result<()> {
        if path.starts_with(&self.root) {
            fs::remove_file(path)
        } else {
            Err(io::Error::other("not a blob path"))
        }
    }
}

/// Writes through a temporary file and a rename, so a blob is either
/// whole or absent. It is not forced to disk: a power cut can lose the
/// last captures, and forcing every blob to disk made the proxy many
/// times slower on Windows.
fn write_atomically(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("krypton-tmp");
    let mut file = fs::File::create(&tmp)?;
    file.write_all(bytes)?;
    drop(file);
    fs::rename(&tmp, path)
}
