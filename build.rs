use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=LIBGHOSTTY_VT_LIB_DIR");
    println!("cargo:rerun-if-env-changed=LIBGHOSTTY_VT_STATIC");
    if env::var("LIBGHOSTTY_VT_STATIC")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
    {
        return;
    }
    let lib_dir = env::var("LIBGHOSTTY_VT_LIB_DIR")
        .ok()
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .or_else(|| {
            let candidate = PathBuf::from(env::var("HOME").ok()?).join("ghostty/zig-out/lib");
            candidate.exists().then_some(candidate)
        })
        .or_else(|| {
            let candidate = PathBuf::from("/usr/local/lib");
            candidate
                .join("libghostty-vt.so")
                .exists()
                .then_some(candidate)
        });
    if let Some(dir) = lib_dir {
        println!("cargo:rustc-link-arg=-Wl,-rpath,{}", dir.display());
    }
}
