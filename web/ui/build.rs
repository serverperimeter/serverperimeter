//! Tells the program which languages exist: every folder of web/src/locales.
fn main() {
    let dir = "../src/locales";
    println!("cargo:rerun-if-changed={dir}");
    let mut l: Vec<String> = std::fs::read_dir(dir).expect("locales").filter_map(|e| e.ok()).filter(|e| e.path().is_dir()).map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    l.sort();
    println!("cargo:rustc-env=UI_LANGS={}", l.join(","));
}
