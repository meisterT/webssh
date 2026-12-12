//! Embedded single-page Canvas frontend assets compiled directly into the `webssh` binary.

pub const INDEX_HTML: &str = include_str!("../web/index.html");
pub const STYLE_CSS: &str = include_str!("../web/style.css");
pub const APP_JS: &str = include_str!("../web/app.js");

/// Render `index.html` with the configured URL prefix (already validated by
/// `config::parse_base_path`, so it is safe to embed verbatim).
pub fn render_index(base_path: &str) -> String {
    INDEX_HTML.replace("{{BASE}}", base_path)
}
