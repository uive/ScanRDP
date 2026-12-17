use std::path::{Path, PathBuf};

/// The directory holding the Windows SDK's `rc.exe`, found without the registry.
///
/// Left to itself winres shells out to `reg.exe` to read "Installed Roots", and
/// when that is not available it falls back to `<toolkit>\bin\x64\rc.exe` - a
/// layout only older SDKs had, so the build then dies on a path that does not
/// exist. Pointing the toolkit at the real `bin\<version>\x64` directory skips
/// the lookup entirely; winres still derives the include root from it
/// (`bin\<version>` -> `Include\<version>`).
///
/// `WINRES_RC_DIR` overrides the search for an SDK installed somewhere unusual.
#[cfg(windows)]
fn find_rc_dir() -> Option<String> {
    if let Ok(dir) = std::env::var("WINRES_RC_DIR") {
        if Path::new(&dir).join("rc.exe").exists() {
            return Some(dir);
        }
    }

    let mut best: Option<(Vec<u32>, PathBuf)> = None;
    for var in ["ProgramFiles(x86)", "ProgramFiles"] {
        let Ok(base) = std::env::var(var) else {
            continue;
        };
        let bin = PathBuf::from(base).join("Windows Kits").join("10").join("bin");
        let Ok(entries) = std::fs::read_dir(&bin) else {
            continue;
        };
        for entry in entries.flatten() {
            let dir = entry.path().join("x64");
            if !dir.join("rc.exe").exists() {
                continue;
            }
            let version: Vec<u32> = entry
                .file_name()
                .to_string_lossy()
                .split('.')
                .filter_map(|part| part.parse::<u32>().ok())
                .collect();
            // A plain string compare would rank "10.0.9.0" above "10.0.26100.0".
            if best.as_ref().map(|(v, _)| version > *v).unwrap_or(true) {
                best = Some((version, dir));
            }
        }
    }
    best.map(|(_, dir)| dir.to_string_lossy().to_string())
}

fn main() {
    #[cfg(windows)]
    {
        use std::io::Write;
        let mut res = winres::WindowsResource::new();
        res.set_icon("../../res/icon.ico")
            .set_language(winapi::um::winnt::MAKELANGID(
                winapi::um::winnt::LANG_ENGLISH,
                winapi::um::winnt::SUBLANG_ENGLISH_US,
            ))
            .set_manifest_file("../../res/manifest.xml");
        match find_rc_dir() {
            Some(dir) => {
                println!("cargo:warning=using rc.exe from {dir}");
                res.set_toolkit_path(&dir);
            }
            None => println!(
                "cargo:warning=rc.exe not found under the Windows 10 SDK, falling back to winres' own lookup"
            ),
        }
        match res.compile() {
            Err(e) => {
                write!(std::io::stderr(), "{}", e).unwrap();
                std::process::exit(1);
            }
            Ok(_) => {}
        }
    }
}
