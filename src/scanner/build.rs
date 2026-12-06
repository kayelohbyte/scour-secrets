//! Building a [`StreamScanner`]: pattern partitioning, the literal
//! automaton, the regex prefilter set, keyword gates, and loading from
//! secrets files.

use super::{
    compile_err, ScanConfig, ScanPattern, SecretsLoadResult, StreamScanner, DEFAULT_MAX_PATTERNS,
    KV_LABEL_SUFFIX, MAX_LITERAL_PATTERNS, REGEX_DFA_SIZE_LIMIT, REGEX_SET_SIZE_CAP,
    REGEX_SIZE_LIMIT,
};
use crate::category::Category;
use crate::error::{Result, SanitizeError};
use crate::store::MappingStore;
use aho_corasick::AhoCorasick;
use regex::bytes::RegexSetBuilder;
use std::collections::HashMap;
use std::sync::Arc;

impl StreamScanner {
    /// Create a new streaming scanner.
    ///
    /// # Arguments
    ///
    /// - `patterns` — the set of patterns to scan for.
    /// - `store` — the mapping store for dedup-consistent replacements.
    /// - `config` — chunking / overlap configuration.
    ///
    /// # Errors
    ///
    /// Returns [`SanitizeError::InvalidConfig`] if the configuration is
    /// invalid (e.g. `chunk_size == 0` or `overlap_size >= chunk_size`).
    pub fn new(
        patterns: Vec<ScanPattern>,
        store: Arc<MappingStore>,
        config: ScanConfig,
    ) -> Result<Self> {
        Self::new_with_max_patterns(patterns, store, config, DEFAULT_MAX_PATTERNS)
    }

    /// Create a new streaming scanner with a custom pattern limit.
    ///
    /// This is identical to [`new`](Self::new) but allows overriding the
    /// default regex pattern cap (10 000).  Use this when you have a
    /// legitimate need for more regex patterns and have verified that your
    /// system has enough memory for the resulting `RegexSet`.
    ///
    /// `max_patterns` applies to regex-bound patterns only. Literal patterns
    /// are matched by a shared Aho-Corasick automaton and are capped
    /// separately at 500 000, independent of this parameter.
    ///
    /// # Errors
    ///
    /// Returns [`SanitizeError::InvalidConfig`] if the configuration is
    /// invalid, the regex pattern count exceeds `max_patterns`, or the
    /// literal pattern count exceeds the literal cap.
    pub fn new_with_max_patterns(
        patterns: Vec<ScanPattern>,
        store: Arc<MappingStore>,
        config: ScanConfig,
        max_patterns: usize,
    ) -> Result<Self> {
        config.validate()?;

        // Partition patterns into literal (Aho-Corasick) and regex (RegexSet)
        // so each is matched by the most efficient engine.
        let mut literal_bytes: Vec<Vec<u8>> = Vec::new();
        let mut literal_indices: Vec<usize> = Vec::new();
        let mut regex_strs: Vec<&str> = Vec::new();
        let mut regex_indices: Vec<usize> = Vec::new();

        for (i, pattern) in patterns.iter().enumerate() {
            if let Some(lit) = &pattern.literal {
                literal_bytes.push(lit.as_bytes().to_vec());
                literal_indices.push(i);
            } else {
                regex_strs.push(pattern.regex_pattern());
                regex_indices.push(i);
            }
        }

        // Boundary-coverage guarantee: consecutive windows overlap by
        // `overlap_size` bytes, so an occurrence of a literal of length L is
        // guaranteed to fall fully inside some window only when
        // `overlap_size >= L` — with a shorter overlap, part of a straddling
        // occurrence is committed unreplaced (a silent leak; found by the
        // fuzz leak oracle). The longest literal is known right here, so
        // enforce the documented "overlap ≥ longest expected match" contract
        // instead of trusting callers to size it. Growth is capped: peak
        // memory is ≈ 2 × chunk + overlap, so a pathological multi-megabyte
        // literal must not balloon it without bound; beyond the cap we warn
        // (length only, never content) that boundary misses are possible.
        let mut config = config;
        if let Some(max_lit) = literal_bytes.iter().map(Vec::len).max() {
            const MAX_AUTO_OVERLAP: usize = 16 * 1024 * 1024;
            let needed = max_lit.min(MAX_AUTO_OVERLAP);
            if config.overlap_size < needed {
                config.overlap_size = needed;
            }
            if config.chunk_size <= config.overlap_size {
                config.chunk_size = config.overlap_size + 1;
            }
            if max_lit > MAX_AUTO_OVERLAP {
                tracing::warn!(
                    literal_len = max_lit,
                    "literal pattern exceeds the maximum auto-grown overlap; \
                     occurrences straddling chunk boundaries may be missed"
                );
            }
        }

        // F-05 fix: enforce maximum pattern count to bound automaton memory.
        // Only regex-bound patterns count toward `max_patterns` — the
        // RegexSet is what scales linearly per pattern. Literals go to a
        // shared Aho-Corasick automaton and get their own, far looser cap:
        // a profile pass over a large input routinely discovers tens of
        // thousands of literal field values.
        if regex_strs.len() > max_patterns {
            return Err(SanitizeError::InvalidConfig(format!(
                "regex pattern count ({}) exceeds maximum allowed ({}) — \
                 RegexSet memory scales linearly with pattern count",
                regex_strs.len(),
                max_patterns
            )));
        }
        if literal_bytes.len() > MAX_LITERAL_PATTERNS {
            return Err(SanitizeError::InvalidConfig(format!(
                "literal pattern count ({}) exceeds maximum allowed ({})",
                literal_bytes.len(),
                MAX_LITERAL_PATTERNS
            )));
        }

        // Build Aho-Corasick automaton for literal patterns (SIMD-accelerated,
        // single O(n) pass over the input per chunk).
        let aho_corasick = if literal_bytes.is_empty() {
            None
        } else {
            Some(AhoCorasick::new(&literal_bytes).map_err(compile_err)?)
        };

        // Build RegexSet from non-literal patterns only (R-3 pre-filter).
        let regex_set = if regex_strs.is_empty() {
            RegexSetBuilder::new(Vec::<&str>::new())
                .size_limit(REGEX_SIZE_LIMIT)
                .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
                .build()
                .map_err(compile_err)?
        } else {
            RegexSetBuilder::new(&regex_strs)
                .size_limit((REGEX_SIZE_LIMIT * regex_strs.len().max(1)).min(REGEX_SET_SIZE_CAP))
                .dfa_size_limit(
                    (REGEX_DFA_SIZE_LIMIT * regex_strs.len().max(1)).min(REGEX_SET_SIZE_CAP),
                )
                .build()
                .map_err(compile_err)?
        };

        let (keyword_ac, pattern_keywords) = build_keyword_gates(&patterns)?;

        let mut literals_sorted = literal_indices.clone();
        literals_sorted.sort_by(|&a, &b| patterns[a].literal.cmp(&patterns[b].literal));
        Ok(Self {
            patterns,
            regex_set,
            regex_indices,
            aho_corasick,
            literal_indices,
            literals_sorted,
            keyword_ac,
            pattern_keywords,
            store,
            config,
        })
    }

    /// Create a copy of this scanner extended with additional literal patterns.
    ///
    /// Clones the existing pattern set and appends `extra`, then rebuilds
    /// the internal Aho-Corasick and RegexSet automata. Used by the
    /// format-preserving structured pass to scan original bytes with
    /// discovered field-value literals added to the base pattern set.
    ///
    /// # Errors
    ///
    /// Returns [`SanitizeError`] if automaton construction fails or the
    /// combined pattern counts exceed the default regex/literal limits.
    pub fn with_extra_literals(&self, extra: Vec<ScanPattern>) -> Result<Self> {
        let mut patterns = self.patterns.clone();
        patterns.extend(extra);
        Self::new(patterns, Arc::clone(&self.store), self.config.clone())
    }

    /// Build a scanner suitable for format-preserving structured-file passes.
    ///
    /// Patterns whose labels end with `"_kv"` are excluded from the base set.
    /// Those patterns match both a key name and its value (e.g. `password: s3cr3t`)
    /// as a single unit; in a structured pass the key must survive untouched so
    /// only the discovered field-value literals are safe to replace.
    ///
    /// `extra` (the profile-discovered literals) are always included.
    ///
    /// # Errors
    ///
    /// Returns [`SanitizeError`] if Aho-Corasick or RegexSet construction fails
    /// or the combined pattern counts exceed the default regex/literal limits.
    pub fn for_structured_pass(&self, extra: Vec<ScanPattern>) -> Result<Self> {
        let mut patterns: Vec<ScanPattern> = self
            .patterns
            .iter()
            .filter(|p| !p.label.ends_with(KV_LABEL_SUFFIX))
            .cloned()
            .collect();
        patterns.extend(extra);
        Self::new(patterns, Arc::clone(&self.store), self.config.clone())
    }

    /// Whether this scanner already has a literal pattern for `literal` under
    /// `category`, so adding another would change nothing.
    #[must_use]
    pub fn has_literal(&self, category: &Category, literal: &str) -> bool {
        let lit = |i: usize| self.patterns[i].literal.as_deref().unwrap_or_default();
        let start = self.literals_sorted.partition_point(|&i| lit(i) < literal);
        self.literals_sorted[start..]
            .iter()
            .take_while(|&&i| lit(i) == literal)
            .any(|&i| self.patterns[i].category == *category)
    }

    /// Access the scanner's configuration.
    #[must_use]
    pub fn config(&self) -> &ScanConfig {
        &self.config
    }

    /// Access the underlying mapping store.
    #[must_use]
    pub fn store(&self) -> &Arc<MappingStore> {
        &self.store
    }

    /// Number of patterns registered in this scanner.
    #[must_use]
    pub fn pattern_count(&self) -> usize {
        self.patterns.len()
    }

    /// Create a scanner from an encrypted secrets file.
    ///
    /// Decrypts the file in memory, parses the entries, compiles
    /// patterns, and returns the scanner ready to scan. Decrypted
    /// plaintext is scrubbed from memory after parsing.
    ///
    /// # Arguments
    ///
    /// - `encrypted_bytes` — raw bytes of the `.enc` file.
    /// - `password` — user password.
    /// - `format` — optional format override for the plaintext.
    /// - `store` — mapping store for dedup-consistent replacements.
    /// - `config` — chunking / overlap configuration.
    /// - `extra_patterns` — additional patterns to merge in.
    ///
    /// # Returns
    ///
    /// `(scanner, warnings, allow_patterns)` where `warnings` lists entries
    /// that failed to compile (index + error) and `allow_patterns` are the
    /// raw strings from `kind: allow` entries — pass these to
    /// [`AllowlistMatcher::new`](crate::allowlist::AllowlistMatcher) to
    /// suppress replacements for known-safe values.
    ///
    /// # Errors
    ///
    /// Returns a secrets-related [`SanitizeError`] on decryption failure
    /// or [`SanitizeError::InvalidConfig`] on invalid scanner config.
    pub fn from_encrypted_secrets(
        encrypted_bytes: &[u8],
        password: &str,
        format: Option<crate::secrets::SecretsFormat>,
        store: Arc<MappingStore>,
        config: ScanConfig,
        extra_patterns: Vec<ScanPattern>,
    ) -> Result<SecretsLoadResult> {
        let ((mut patterns, warnings), allow_patterns) =
            crate::secrets::load_encrypted_secrets(encrypted_bytes, password, format)?;
        patterns.extend(extra_patterns);
        let scanner = Self::new(patterns, store, config)?;
        Ok(SecretsLoadResult {
            scanner,
            warnings,
            allow_patterns,
        })
    }

    /// Create a scanner from a plaintext secrets file.
    ///
    /// Convenience for development / testing without encryption.
    ///
    /// # Returns
    ///
    /// `(scanner, warnings, allow_patterns)` where `allow_patterns` are the
    /// raw strings from `kind: allow` entries — pass these to
    /// [`AllowlistMatcher::new`](crate::allowlist::AllowlistMatcher) to
    /// suppress replacements for known-safe values.
    ///
    /// # Errors
    ///
    /// Returns a secrets-related [`SanitizeError`] on parse failure
    /// or [`SanitizeError::InvalidConfig`] on invalid scanner config.
    pub fn from_plaintext_secrets(
        plaintext: &[u8],
        format: Option<crate::secrets::SecretsFormat>,
        store: Arc<MappingStore>,
        config: ScanConfig,
        extra_patterns: Vec<ScanPattern>,
    ) -> Result<SecretsLoadResult> {
        let ((mut patterns, warnings), allow_patterns) =
            crate::secrets::load_plaintext_secrets(plaintext, format)?;
        patterns.extend(extra_patterns);
        let scanner = Self::new(patterns, store, config)?;
        Ok(SecretsLoadResult {
            scanner,
            warnings,
            allow_patterns,
        })
    }

    // ---- Internal helpers ----
}

/// Keyword gates: one ASCII-case-insensitive automaton over every distinct
/// pattern keyword, and per pattern the indices of its keywords in it.
pub(super) fn build_keyword_gates(
    patterns: &[ScanPattern],
) -> Result<(Option<AhoCorasick>, Vec<Vec<usize>>)> {
    let mut keyword_list: Vec<&str> = Vec::new();
    let mut keyword_ids: HashMap<&str, usize> = HashMap::new();
    let mut pattern_keywords: Vec<Vec<usize>> = Vec::with_capacity(patterns.len());
    for p in patterns {
        let ids = p
            .keywords
            .iter()
            .map(|k| {
                *keyword_ids.entry(k.as_str()).or_insert_with(|| {
                    keyword_list.push(k.as_str());
                    keyword_list.len() - 1
                })
            })
            .collect();
        pattern_keywords.push(ids);
    }
    if keyword_list.is_empty() {
        return Ok((None, pattern_keywords));
    }
    // A DFA: the keyword set is small (hundreds) and is run over every
    // window, so trade a little build time for scan throughput.
    let ac = AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .kind(Some(aho_corasick::AhoCorasickKind::DFA))
        .build(&keyword_list)
        .map_err(compile_err)?;
    Ok((Some(ac), pattern_keywords))
}
