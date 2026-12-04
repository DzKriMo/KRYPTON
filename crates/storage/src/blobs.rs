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
}

/// Writes to a temporary file first so a crash never leaves a half
/// written blob under its final name.
fn write_atomically(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("krypton-tmp");
    let mut file = fs::File::create(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)
}
