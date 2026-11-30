//! Files and folders only this user can open.
//!
//! A private file has mode 0600 and a private folder 0700, from the moment it's made, not once it's
//! been tightened, as someone who opened it in between would keep what they opened. Each program asks
//! for these here rather than setting modes itself.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

const FILE_MODE: u32 = 0o600;
const FOLDER_MODE: u32 = 0o700;
const OTHERS_ACCESS: u32 = 0o077;

/// Opens a file as `options` say, which create it if it isn't there. One it creates is private from the
/// start.
pub fn open(options: &mut OpenOptions, path: &Path) -> io::Result<File> {
    options.mode(FILE_MODE).open(path)
}

/// Makes what's at `path` private, a file or a folder, whatever it allowed before.
pub fn restrict(path: &Path) -> io::Result<()> {
    let mode = if fs::metadata(path)?.is_dir() {
        FOLDER_MODE
    } else {
        FILE_MODE
    };
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

/// Creates the folders that are missing, each one private, and leaves one already there as it was.
pub fn create_dir_all(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(FOLDER_MODE)
        .create(path)
}

/// Creates the folders that are missing, and makes this one private even if it was there already.
pub fn make_private_dir(path: &Path) -> io::Result<()> {
    create_dir_all(path)?;
    restrict(path)
}

/// Creates exactly this folder, private, and fails if anything is there already.
pub fn new_dir(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new().mode(FOLDER_MODE).create(path)
}

/// Whether anyone but this user could open what's at `path`.
pub fn others_can_open(path: &Path) -> io::Result<bool> {
    Ok(fs::metadata(path)?.permissions().mode() & OTHERS_ACCESS != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bug this catches: a folder an older install left open to others taken as the host's
    /// private folder because it was already there.
    #[test]
    fn a_folder_made_private_is_private_even_if_it_was_there_open() {
        let directory =
            std::env::temp_dir().join(format!("splint-open-dir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir(&directory).unwrap();
        // Everyone may read and list it, as a umask of 022 leaves a folder.
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(others_can_open(&directory).unwrap());
        make_private_dir(&directory).unwrap();
        assert!(!others_can_open(&directory).unwrap());
        fs::remove_dir_all(&directory).unwrap();
    }
}
