use std::{
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

/// A uniquely named temporary directory that is removed when dropped.
pub struct TestRoot(PathBuf);

impl TestRoot {
    pub fn create() -> Self {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("the system clock should be after the Unix epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "carcel-sandbox-pal-unix-{}-{timestamp}",
            std::process::id(),
        ));
        fs::create_dir(&path).expect("the isolated test root should be created");
        Self(path)
    }

    pub fn path(&self) -> &PathBuf {
        &self.0
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        // Cleanup is best-effort because Drop cannot report an error and this directory is test-only.
        if let Err(cleanup_error) = fs::remove_dir_all(&self.0) {
            eprintln!("could not remove temporary test root: {cleanup_error}");
        }
    }
}
