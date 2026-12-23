// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

const CONFIG_FILE: &str = "config.toml";

/// A configuration file that only the current user can access.
#[derive(Debug)]
pub struct PrivateConfigFile {
    directory: PathBuf,
    path: PathBuf,
}

impl PrivateConfigFile {
    /// Open the configuration file in the named directory of the user's configuration directory
    pub fn new(directory: &str) -> io::Result<Self> {
        let base = dirs::config_dir().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "Failed to determine the user's configuration directory",
            )
        })?;
        Self::new_in(&base, directory)
    }

    /// Open the configuration file in the named directory of the base directory
    pub fn new_in(base: &Path, directory: &str) -> io::Result<Self> {
        let directory = base.join(directory);
        create_private_directory(&directory)?;

        let path = directory.join(CONFIG_FILE);
        create_private_file(&path)?;

        Ok(Self { directory, path })
    }

    /// Get the path of the configuration file
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Replace the contents of the configuration file
    pub fn write(&self, contents: &[u8]) -> io::Result<()> {
        // The temporary file is created with owner only permissions
        let mut file = NamedTempFile::new_in(&self.directory)?;
        file.write_all(contents)?;
        file.as_file().sync_all()?;
        file.persist(&self.path).map_err(|err| err.error)?;
        Ok(())
    }
}

#[cfg(unix)]
fn create_private_directory(directory: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)?;
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn create_private_directory(directory: &Path) -> io::Result<()> {
    fs::create_dir_all(directory)
}

#[cfg(unix)]
fn create_private_file(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn create_private_file(path: &Path) -> io::Result<()> {
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map(|_| ())
}

#[cfg(all(test, unix))]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt, path::Path};

    use super::PrivateConfigFile;

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// A new directory and file are created owner only rather than with the umask defaults
    #[test]
    fn new_files_are_owner_only() {
        let base = tempfile::tempdir().unwrap();
        let file = PrivateConfigFile::new_in(base.path(), "cli").unwrap();

        file.write(b"token = \"secret\"").unwrap();

        assert_eq!(mode(&base.path().join("cli")), 0o700);
        assert_eq!(mode(file.path()), 0o600);
        assert_eq!(
            fs::read_to_string(file.path()).unwrap(),
            "token = \"secret\""
        );
    }

    /// An existing directory and file with broad permissions are tightened before anything is
    /// written to them
    #[test]
    fn existing_files_are_tightened() {
        let base = tempfile::tempdir().unwrap();
        let directory = base.path().join("cli");
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(directory.join("config.toml"), "host = \"example\"").unwrap();
        fs::set_permissions(
            directory.join("config.toml"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();

        let file = PrivateConfigFile::new_in(base.path(), "cli").unwrap();
        assert_eq!(mode(&directory), 0o700);
        assert_eq!(mode(file.path()), 0o600);
        assert_eq!(
            fs::read_to_string(file.path()).unwrap(),
            "host = \"example\""
        );

        file.write(b"token = \"secret\"").unwrap();
        assert_eq!(mode(file.path()), 0o600);
    }

    /// A reader that opened the file before a write never sees the written contents
    #[test]
    fn writes_do_not_reach_open_readers() {
        let base = tempfile::tempdir().unwrap();
        let file = PrivateConfigFile::new_in(base.path(), "cli").unwrap();
        let early_reader = fs::File::open(file.path()).unwrap();

        file.write(b"token = \"secret\"").unwrap();

        assert_eq!(early_reader.metadata().unwrap().len(), 0);
    }
}
