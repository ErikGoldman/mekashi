use std::path::{Path, PathBuf};

pub fn contracts() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Compares with a checked-in file, or rewrites the file when `UPDATE_FIXTURES` is set.
pub fn matches_file(path: &Path, expected: &[u8]) {
    if std::env::var_os("UPDATE_FIXTURES").is_some() {
        std::fs::write(path, expected).unwrap();
    }
    assert!(
        std::fs::read(path).is_ok_and(|actual| actual == expected),
        "{} is out of date",
        path.display()
    );
}
