//! Fuzz target: INI structured processor.
//!
//! `IniProcessor` uses a hand-rolled parser (split on newlines, detect
//! `[section]` headers, split on `=`). Feeds arbitrary bytes to ensure
//! it never panics on malformed input — unterminated sections, duplicate
//! keys, missing `=`, binary content, etc.

#![no_main]

use libfuzzer_sys::fuzz_target;
use scour_secrets::category::Category;
use scour_secrets::generator::HmacGenerator;
use scour_secrets::processor::ini_proc::IniProcessor;
use scour_secrets::processor::{FieldRule, FileTypeProfile, Processor};
use scour_secrets::store::MappingStore;
use std::sync::Arc;

fuzz_target!(|data: &[u8]| {
    if data.len() > 256 * 1024 {
        return;
    }

    let gen = Arc::new(HmacGenerator::new([0x12u8; 32]));
    let store = MappingStore::new(gen, Some(5000));

    let profile = FileTypeProfile::new(
        "ini",
        vec![
            FieldRule::new("*.password").with_category(Category::Custom("password".into())),
            FieldRule::new("*.secret").with_category(Category::Custom("secret".into())),
            FieldRule::new("*").with_category(Category::Custom("generic".into())),
        ],
    )
    .with_extension("ini")
    .with_extension("cfg");

    let processor = IniProcessor;
    if processor.can_handle(data, &profile) {
        let _ = processor.process(data, &profile, &store);
    }

    // Leak oracle: canary under a `*.password`-matched key, fuzzer bytes
    // flattened onto one line as a sibling value (INI values are line-bound).
    if !scour_secrets_fuzz::data_contains_canary(data) {
        let junk: String = String::from_utf8_lossy(data)
            .chars()
            .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
            .collect();
        let doc = format!(
            "[a]\npassword={}\njunk={junk}\n",
            scour_secrets_fuzz::CANARY
        );
        if let Ok(output) = processor.process(doc.as_bytes(), &profile, &store) {
            scour_secrets_fuzz::assert_no_canary(&output, "INI process");
        }
    }
});
