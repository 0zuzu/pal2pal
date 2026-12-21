use std::{
    env, fs,
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    process::Command,
    time::SystemTime,
};

fn latest_modified(path: &Path) -> io::Result<SystemTime> {
    let metadata = fs::metadata(path)?;
    let mut latest = metadata.modified()?;
    if metadata.is_dir() {
        for entry in fs::read_dir(path)? {
            latest = latest.max(latest_modified(&entry?.path())?);
        }
    }
    Ok(latest)
}

fn main() {
    let manifest_dir =
        env::var("CARGO_MANIFEST_DIR").expect("Cargo should provide CARGO_MANIFEST_DIR");
    let manifest_dir = PathBuf::from(manifest_dir);
    for path in [
        "build.rs",
        "tauri.conf.json",
        "tauri.dev.conf.json",
        "package.json",
        "package-lock.json",
        "vite.config.ts",
        "svelte.config.js",
        "tsconfig.json",
        "web/index.html",
        "web/src",
    ] {
        println!("cargo:rerun-if-changed={path}");
    }

    let output_index = manifest_dir.join("web/dist/index.html");
    let output_modified = match fs::metadata(&output_index) {
        Ok(metadata) => Some(
            metadata
                .modified()
                .expect("failed to read the frontend bundle timestamp"),
        ),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => panic!("failed to inspect the frontend bundle: {error}"),
    };
    let source_paths = [
        "package.json",
        "package-lock.json",
        "vite.config.ts",
        "svelte.config.js",
        "tsconfig.json",
        "web/index.html",
        "web/src",
    ];
    let frontend_is_stale = if let Some(output_modified) = output_modified {
        source_paths
            .iter()
            .map(|path| latest_modified(&manifest_dir.join(path)))
            .collect::<io::Result<Vec<_>>>()
            .expect("failed to inspect frontend source timestamps")
            .into_iter()
            .any(|source_modified| source_modified > output_modified)
    } else {
        true
    };

    if frontend_is_stale {
        #[cfg(windows)]
        let status = Command::new("cmd")
            .args(["/C", "npm run build"])
            .current_dir(&manifest_dir)
            .status()
            .expect("failed to start npm; install Node.js and the frontend dependencies");

        #[cfg(not(windows))]
        let status = Command::new("npm")
            .args(["run", "build"])
            .current_dir(&manifest_dir)
            .status()
            .expect("failed to start npm; install Node.js and the frontend dependencies");

        assert!(
            status.success(),
            "building the Svelte frontend failed; run `npm install` in crates/tauri and retry"
        );
    }

    tauri_build::build()
}
