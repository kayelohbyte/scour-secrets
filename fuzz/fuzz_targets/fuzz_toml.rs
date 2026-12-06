//! Fuzz target: TOML structured processor.
//!
//! Feeds arbitrary bytes through both `TomlProcessor::process` (re-serialize
//! path) and the span-based edit path (`process_to_edits` + `apply_edits`, via
//! `ProcessorRegistry::process_to_edits`) to ensure neither panics on malformed
//! or adversarial input — the toml_edit span path does byte-span slicing on
//! untrusted parser output, so it is the higher-risk path.

#![no_main]

use libfuzzer_sys::fuzz_target;
use scour_secrets::category::Category;
use scour_secrets::generator::HmacGenerator;
use scour_secrets::processor::toml_proc::TomlProcessor;
use scour_secrets::processor::{FieldRule, FileTypeProfile, Processor, ProcessorRegistry};
use scour_secrets::store::MappingStore;
use std::sync::Arc;

fuzz_target!(|data: &[u8]| {
    // Limit input size to avoid timeouts on huge blobs.
    if data.len() > 256 * 1024 {
        return;
    }

    let gen = Arc::new(HmacGenerator::new([0xABu8; 32]));
    let store = MappingStore::new(gen, Some(5000));

    let profile = FileTypeProfile::new(
        "toml",
        vec![
            FieldRule::new("*").with_category(Category::Custom("field".into())),
            FieldRule::new("*.password").with_category(Category::Custom("password".into())),
            FieldRule::new("*.email").with_category(Category::Email),
        ],
    )
    .with_extension("toml");

    let processor = TomlProcessor;
    if processor.can_handle(data, &profile) {
        let _ = processor.process(data, &profile, &store);
    }
    // Span-based edit path (toml_edit parse → span edits → apply_edits).
    let registry = ProcessorRegistry::with_builtins();
    let _ = registry.process_to_edits(data, &profile, &store);

    // Leak oracle: JSON string escaping is valid inside a TOML basic string
    // for everything serde_json escapes; inputs TOML still rejects (e.g. raw
    // DEL) just error out, which is fail-closed and fine.
    if !scour_secrets_fuzz::data_contains_canary(data) {
        let junk = serde_json::to_string(&String::from_utf8_lossy(data)).unwrap();
        let doc = format!(
            "junk = {junk}\n[a]\npassword = \"{}\"\n",
            scour_secrets_fuzz::CANARY
        );
        if let Ok(output) = processor.process(doc.as_bytes(), &profile, &store) {
            scour_secrets_fuzz::assert_no_canary(&output, "TOML process");
        }
        if let Ok(Some((output, _))) = registry.process_to_edits(doc.as_bytes(), &profile, &store) {
            scour_secrets_fuzz::assert_no_canary(&output, "TOML span-edit");
        }
    }
});
