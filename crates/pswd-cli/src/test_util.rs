use std::{
    fs::{self, File},
    io::Read,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use pswd_core::{KdfParameters, Storage};

const TEST_KDF: KdfParameters = KdfParameters {
    memory_cost: 8,
    time_cost: 1,
    parallelism: 1,
};

pub(crate) fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("pswd-edit-test-{}-{}", std::process::id(), name))
}

pub(crate) fn temp_editor_script(script: &str, unique: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "pswd-edit-editor-{}-{}",
        std::process::id(),
        unique
    ));
    let _ = fs::remove_file(&path);
    fs::write(&path, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    path
}

pub(crate) fn make_storage(path: &PathBuf, content: &[u8]) -> Storage<File> {
    let _ = fs::remove_file(path);
    let mut storage =
        Storage::init_with_kdf_parameters(File::create_new(path).unwrap(), "master", TEST_KDF)
            .unwrap();
    storage
        .insert(
            "test.txt",
            &mut content.to_vec().as_slice(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap(),
        )
        .unwrap();
    storage
}

pub(crate) fn read_entry(storage: &mut Storage<File>, name: &str) -> Vec<u8> {
    let mut reader = storage.read(name).unwrap();
    let mut out = Vec::new();
    reader.read_to_end(&mut out).unwrap();
    out
}
