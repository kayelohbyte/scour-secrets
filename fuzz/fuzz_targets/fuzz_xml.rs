//! Fuzz target: XML structured processor.
//!
//! Feeds arbitrary bytes through `XmlProcessor::process` to ensure it never
//! panics on malformed or adversarial XML input (deeply nested elements,
//! crafted entity references, oversized attribute values, etc.).

#![no_main]

use libfuzzer_sys::fuzz_target;
use scour_secrets::category::Category;
use scour_secrets::generator::HmacGenerator;
use scour_secrets::processor::xml_proc::XmlProcessor;
use scour_secrets::processor::{FieldRule, FileTypeProfile, Processor, ProcessorRegistry};
use scour_secrets::store::MappingStore;
use std::sync::Arc;

fuzz_target!(|data: &[u8]| {
    if data.len() > 256 * 1024 {
        return;
    }

    let gen = Arc::new(HmacGenerator::new([0xEFu8; 32]));
    let store = MappingStore::new(gen, Some(5000));

    let profile = FileTypeProfile::new(
        "xml",
        vec![
            // XML paths are slash-separated; `*` matches any element/attribute.
            FieldRule::new("*").with_category(Category::Custom("field".into())),
        ],
    )
    .with_extension("xml");

    let processor = XmlProcessor;
    if processor.can_handle(data, &profile) {
        let _ = processor.process(data, &profile, &store);
    }
    // Span-based edit path (quick-xml walk + attribute-span scan → apply_edits).
    let registry = ProcessorRegistry::with_builtins();
    let _ = registry.process_to_edits(data, &profile, &store);

    // Leak oracle: canary in a `*`-matched element, fuzzer bytes
    // entity-escaped in a sibling element (inputs XML still rejects, e.g.
    // raw control characters, just error out — fail-closed).
    if !scour_secrets_fuzz::data_contains_canary(data) {
        let junk = String::from_utf8_lossy(data)
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        let doc = format!(
            "<root><password>{}</password><junk>{junk}</junk></root>",
            scour_secrets_fuzz::CANARY
        );
        if let Ok(output) = processor.process(doc.as_bytes(), &profile, &store) {
            scour_secrets_fuzz::assert_no_canary(&output, "XML process");
        }
        if let Ok(Some((output, _))) = registry.process_to_edits(doc.as_bytes(), &profile, &store) {
            scour_secrets_fuzz::assert_no_canary(&output, "XML span-edit");
        }
    }
});
