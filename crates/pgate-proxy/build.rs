//! Gathers the web console for `src/console/assets.rs` to embed: the front
//! built in `console/dist` (`bun run build`, see docs/observability/console.md), else a page
//! saying it was not built, so that `cargo build` needs nothing but cargo.

use std::path::Path;
use std::{env, fs, io};

const NOT_BUILT: &str = "<!doctype html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\">\
<title>pgate console</title></head>\n<body>\n<h1>pgate console</h1>\n\
<p>This <code>pgated</code> was compiled without the web console: build it \
(<code>bun install &amp;&amp; bun run build</code> in <code>console/</code>) and compile \
<code>pgated</code> again, or use the official image.</p>\n</body>\n</html>\n";

fn main() -> io::Result<()> {
    let dist = Path::new(&env::var("CARGO_MANIFEST_DIR").expect("set by cargo"))
        .join("../../console/dist");
    let embedded = Path::new(&env::var("OUT_DIR").expect("set by cargo")).join("console");
    println!("cargo:rerun-if-changed={}", dist.display());
    println!("cargo:rustc-check-cfg=cfg(console_built)");

    if embedded.exists() {
        fs::remove_dir_all(&embedded)?;
    }
    if dist.join("index.html").is_file() {
        copy(&dist, &embedded)?;
        println!("cargo:rustc-cfg=console_built");
    } else {
        fs::create_dir_all(&embedded)?;
        fs::write(embedded.join("index.html"), NOT_BUILT)?;
    }
    Ok(())
}

fn copy(from: &Path, to: &Path) -> io::Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}
