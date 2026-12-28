use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::HarnessError;
use crate::model::HarnessCompileOptions;

const DEFAULT_DRIVER: &str = "/usr/lib/afl/libAFLDriver.a";
const FALLBACK_DRIVER: &str = "/usr/local/lib/afl/libAFLDriver.a";

fn resolve_driver_with(requested: &Path, fallback: &Path) -> PathBuf {
    if requested == Path::new(DEFAULT_DRIVER) && !requested.is_file() && fallback.is_file() {
        return fallback.to_path_buf();
    }
    requested.to_path_buf()
}

fn resolve_driver(requested: &Path) -> PathBuf {
    resolve_driver_with(requested, Path::new(FALLBACK_DRIVER))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessCompileResult {
    pub output: PathBuf,

    pub stderr: String,
}

pub fn compile_harness(
    source: &Path,
    options: &HarnessCompileOptions,
) -> Result<HarnessCompileResult, HarnessError> {
    if !source.is_file() {
        return Err(HarnessError::Unsupported {
            detail: format!("harness source `{}` is missing", source.display()),
        });
    }
    let driver = resolve_driver(&options.driver);
    if !driver.is_file() {
        return Err(HarnessError::Unsupported {
            detail: format!(
                "libAFLDriver `{}` is missing; install afl++",
                options.driver.display()
            ),
        });
    }
    if let Some(parent) = options.output.parent() {
        fs::create_dir_all(parent).map_err(|source| {
            HarnessError::io("create harness output directory", parent, source)
        })?;
    }
    let _ = fs::remove_file(&options.output);

    let mut args = vec![
        "-g".to_owned(),
        "-O1".to_owned(),
        "-fsanitize=address,undefined".to_owned(),
        "-fno-omit-frame-pointer".to_owned(),
    ];
    for include in &options.include_dirs {
        args.push(format!("-I{}", include.display()));
    }
    for directory in &options.library_dirs {
        args.push(format!("-L{}", directory.display()));
    }
    args.push(source.to_string_lossy().into_owned());
    args.push("-Wl,--start-group".to_owned());
    for library in &options.libraries {
        args.push(library.to_string_lossy().into_owned());
    }
    args.push(driver.to_string_lossy().into_owned());
    args.push("-Wl,--end-group".to_owned());
    args.push("-o".to_owned());
    args.push(options.output.to_string_lossy().into_owned());
    args.push("-lm".to_owned());
    args.push("-ldl".to_owned());
    args.push("-lpthread".to_owned());
    args.extend(options.extra_flags.iter().cloned());

    let log = options.output.with_extension("compile.log");
    let output = Command::new(&options.compiler)
        .args(&args)
        .output()
        .map_err(|source| {
            if source.kind() == std::io::ErrorKind::NotFound {
                HarnessError::ToolMissing {
                    tool: options.compiler.to_string_lossy().into_owned(),
                }
            } else {
                HarnessError::io("execute harness compiler", &options.compiler, source)
            }
        })?;
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let log_contents = format!(
        "command: {} {}\nstatus: {}\n--- stderr ---\n{}",
        options.compiler.display(),
        args.join(" "),
        output.status,
        stderr
    );
    fs::write(&log, log_contents)
        .map_err(|source| HarnessError::io("write harness compile log", &log, source))?;
    if !output.status.success() {
        return Err(HarnessError::Compile { stderr, log });
    }

    Ok(HarnessCompileResult {
        output: options.output.clone(),
        stderr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_driver_falls_back_to_usr_local() {
        let fallback = Path::new("/etc/hostname");
        let resolved = resolve_driver_with(Path::new(DEFAULT_DRIVER), fallback);
        if Path::new(DEFAULT_DRIVER).is_file() {
            assert_eq!(resolved, PathBuf::from(DEFAULT_DRIVER));
        } else {
            assert_eq!(resolved, fallback.to_path_buf());
        }
    }

    #[test]
    fn explicit_custom_driver_is_not_rewritten() {
        let requested = Path::new("/opt/custom/libAFLDriver.a");
        let resolved = resolve_driver_with(requested, Path::new("/etc/hostname"));
        assert_eq!(resolved, requested.to_path_buf());
    }
}
