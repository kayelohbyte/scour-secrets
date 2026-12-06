//! Per-window matching: finding and selecting matches, the commit point,
//! and writing replacements.

use super::{
    count_newlines, first_participating_group, hex_run_continues, word_bounded,
    word_bounded_hostname, MatchLocation, RawMatch, ScanScratch, ScanStats, StreamScanner,
    KV_LABEL_SUFFIX,
};
use crate::category::Category;
use crate::entropy::shannon_entropy;
use crate::error::Result;

impl StreamScanner {
    /// Find all non-overlapping matches across all patterns.
    ///
    /// Fills `scratch.selected` with the winning non-overlapping matches
    /// for the given `window`.  All three scratch `Vec`s are cleared and
    /// repopulated on each call so callers can freely reuse the same
    /// `ScanScratch` instance across chunks.
    ///
    /// ## Strategy
    ///
    /// 1. **Aho-Corasick** (`aho_corasick`): single O(n) SIMD pass over the
    ///    window reporting every occurrence of every literal pattern,
    ///    including overlapping ones.  This replaces O(k·n) individual regex
    ///    scans for the literal subset.
    /// 2. **RegexSet pre-filter** (R-3 optimisation): fast check of which
    ///    *non-literal* regex patterns have any match in the window.
    /// 3. **Individual regex `find_iter`**: only for regex patterns flagged
    ///    by step 2.
    /// 4. **Sort + greedy dedup**: all raw matches are sorted by start
    ///    (ascending), then length (descending), and a single greedy pass
    ///    selects the final non-overlapping set.
    pub(super) fn find_matches(&self, window: &[u8], scratch: &mut ScanScratch) {
        scratch.all_matches.clear();
        scratch.selected.clear();

        // Step 1: Aho-Corasick overlapping scan for all literal patterns.
        // find_overlapping_iter reports every match position including
        // overlapping ones, so the sort+greedy step below correctly resolves
        // ambiguities between literals (e.g. "abc" vs "abcd" at same offset).
        // Literals never have capture groups — capture is always None.
        if let Some(ac) = &self.aho_corasick {
            for mat in ac.find_overlapping_iter(window) {
                let pattern_idx = self.literal_indices[mat.pattern().as_usize()];
                if self.length_out_of_bounds(pattern_idx, mat.end() - mat.start()) {
                    continue;
                }
                if self.patterns[pattern_idx].word_boundary {
                    let bounded =
                        if matches!(self.patterns[pattern_idx].category, Category::Hostname) {
                            word_bounded_hostname(window, mat.start(), mat.end())
                        } else {
                            word_bounded(window, mat.start(), mat.end())
                        };
                    if !bounded {
                        continue;
                    }
                }
                scratch.all_matches.push(RawMatch {
                    start: mat.start(),
                    end: mat.end(),
                    pattern_idx,
                    capture: None,
                });
            }
        }

        // Steps 2+3: RegexSet pre-filter then individual scan for non-literal
        // patterns.  regex_set only contains non-literal pattern strings, so
        // literals are never scanned twice.
        // Use captures_iter so that patterns with a capture group 1 record
        // the sub-range to replace, while patterns without one fall back to
        // replacing the full match.
        if let Some(kac) = &self.keyword_ac {
            scratch.keyword_present.clear();
            scratch.keyword_present.resize(kac.patterns_len(), false);
            for m in kac.find_overlapping_iter(window) {
                scratch.keyword_present[m.pattern().as_usize()] = true;
            }
        }
        for rs_idx in self.regex_set.matches(window) {
            let pattern_idx = self.regex_indices[rs_idx];
            // Keyword-gated pattern with none of its keywords in this window.
            let gate = &self.pattern_keywords[pattern_idx];
            if !gate.is_empty() && !gate.iter().any(|&k| scratch.keyword_present[k]) {
                continue;
            }
            for cap in self.patterns[pattern_idx].regex.captures_iter(window) {
                let full = cap.get(0).expect("group 0 always exists");
                // Drop matches outside the pattern's configured length bounds
                // (e.g. a `min_length`/`max_length` from the secrets file). The
                // check is on the *match* length, not the window length.
                if self.length_out_of_bounds(pattern_idx, full.end() - full.start()) {
                    continue;
                }
                let capture = first_participating_group(&cap).map(|g| (g.start(), g.end()));
                // Drop matches whose entropy-gated span (capture group 1 if
                // present, else the full match) falls below the pattern's
                // configured `min_entropy` — restores a per-pattern entropy
                // floor for patterns ported from tools that gated on it.
                let entropy_span = capture.unwrap_or((full.start(), full.end()));
                if self.entropy_out_of_bounds(pattern_idx, &window[entropy_span.0..entropy_span.1])
                {
                    continue;
                }
                if self.patterns[pattern_idx].hex_run_guard
                    && hex_run_continues(window, full.start(), full.end())
                {
                    continue;
                }
                let full_span = (full.start(), full.end());
                let Some(span) = self.replacement_span(pattern_idx, window, full_span, capture)
                else {
                    continue;
                };
                let capture = (span != full_span).then_some(span);
                scratch.all_matches.push(RawMatch {
                    start: full.start(),
                    end: full.end(),
                    pattern_idx,
                    capture,
                });
            }
        }

        // Step 4: sort then greedy non-overlapping selection.
        // Skip entirely when no matches were found (the common case for
        // clean data), avoiding an unnecessary sort of an empty Vec.
        if scratch.all_matches.is_empty() {
            return;
        }

        // Primary: start ascending. Secondary: length descending (longer
        // match wins when two matches begin at the same position). Tertiary:
        // pattern order.
        scratch.all_matches.sort_unstable_by(|a, b| {
            a.start
                .cmp(&b.start)
                .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
                // Equal span: the earlier pattern wins, deterministically
                // (built-in rules precede imported packs that overlap them).
                .then_with(|| a.pattern_idx.cmp(&b.pattern_idx))
        });

        let mut last_end = 0;
        scratch.deferred.clear();
        for m in scratch.all_matches.drain(..) {
            if m.start >= last_end {
                last_end = m.end;
                scratch.selected.push(m);
            } else {
                scratch.deferred.push(m);
            }
        }

        // Second pass. A capture-group pattern replaces only its group and
        // emits the rest of its match verbatim, so the first pass can drop a
        // match whose *secret* lies entirely in another match's untouched
        // context — e.g. `curl -H "Authorization: Bearer <t>" … -u u:p`,
        // where the multi-line `-u` rule's match spans the bearer token.
        // Re-admit any dropped match whose replaced span overlaps no replaced
        // span already chosen. Precedence among matches competing for the
        // same bytes is unchanged: the first pass decided those.
        readmit_deferred(scratch);
    }

    /// Whether a match of `len` bytes falls outside pattern `idx`'s configured
    /// min/max length bounds and should be discarded.
    #[inline]
    pub(super) fn length_out_of_bounds(&self, idx: usize, len: usize) -> bool {
        let p = &self.patterns[idx];
        len < p.min_length || len > p.max_length
    }

    /// Whether `span`'s Shannon entropy falls below pattern `idx`'s
    /// configured `min_entropy` and should be discarded. `None` (the
    /// default — no `threshold` configured) never rejects a match.
    #[inline]
    pub(super) fn entropy_out_of_bounds(&self, idx: usize, span: &[u8]) -> bool {
        match self.patterns[idx].min_entropy {
            Some(min_entropy) => shannon_entropy(span) < min_entropy,
            None => false,
        }
    }

    /// Adjust the commit point to avoid splitting a match across the
    /// commit / carry boundary.
    ///
    /// If any match straddles `base_commit` (starts before, ends after),
    /// the commit point is moved to after that match so it is emitted
    /// in full this iteration.
    #[allow(clippy::unused_self)] // keep &self for API consistency with other scanner methods
    pub(super) fn adjusted_commit_point(
        &self,
        matches: &[RawMatch],
        base_commit: usize,
        window_len: usize,
        is_eof: bool,
    ) -> usize {
        if is_eof {
            return window_len;
        }

        let mut commit = base_commit;

        // No match may straddle the commit point: its context and its secret
        // must land on the same side, or the carried part can no longer be
        // recognised in the next window. Full matches can overlap (see
        // `find_matches`), so both passes run to a fixpoint.
        //
        // Forward: a straddling match that ends inside the window is complete
        // — move the commit point past it so it is emitted whole.
        loop {
            let mut moved = false;
            for m in matches {
                if m.start < commit && m.end > commit && m.end < window_len {
                    commit = m.end;
                    moved = true;
                }
            }
            if !moved {
                break;
            }
        }

        // Backward: a straddling match that runs to the right edge of the
        // window may be truncated by the buffer — committing it now would emit
        // a replacement for a *partial* secret and leak the continuation. Pull
        // the commit point back to its start so it is carried and re-scanned
        // whole; any match that then straddles is carried too. `commit` only
        // decreases here, so this terminates.
        loop {
            let mut moved = false;
            for m in matches {
                if m.start < commit && m.end > commit {
                    commit = m.start;
                    moved = true;
                }
            }
            if !moved {
                break;
            }
        }

        // Never exceed window length.
        commit.min(window_len)
    }

    /// Build the output for the committed region by splicing in replacements.
    ///
    /// Writes into `output_buf` (cleared on entry) and increments
    /// `stats.matches_found` / `stats.replacements_applied` for each applied
    /// replacement.  Per-pattern hit counts are written to `pattern_counts`
    /// (indexed by `pattern_idx`); the caller is responsible for folding
    /// these into `ScanStats::pattern_counts` and resetting them.
    ///
    /// `matches` is the full selected set for the window (may include matches
    /// in the carry region beyond `committed`).  Because `adjusted_commit_point`
    /// guarantees no replaced span straddles the boundary, any match whose
    /// span starts before `committed.len()` also ends within it.  The loop
    /// breaks early once a span starts at or beyond `committed.len()`, since
    /// matches are sorted by span start.
    ///
    /// `window_file_offset` and `newlines_before_window` are used to compute
    /// the absolute byte offset and 1-based line number for each committed
    /// match, which are delivered to `on_match`. The newline scan is
    /// incremental: we scan only the bytes between consecutive matches, not
    /// the full committed region.
    ///
    /// # Note on `from_utf8_lossy`
    ///
    /// `String::from_utf8_lossy` returns `Cow::Borrowed(&str)` for valid
    /// UTF-8 input (the common case for ASCII secrets) — no heap allocation
    /// on the hot path.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_replacements(
        &self,
        committed: &[u8],
        matches: &[RawMatch],
        stats: &mut ScanStats,
        output_buf: &mut Vec<u8>,
        pattern_counts: &mut [u64],
        window_file_offset: u64,
        newlines_before_window: u64,
        on_match: &mut dyn FnMut(MatchLocation),
    ) -> Result<()> {
        output_buf.clear();

        let mut last_end = 0;
        // Running newline count within the committed region, advanced
        // incrementally so we only scan the bytes between matches.
        let mut newlines_in_committed: u64 = 0;
        let mut newline_scan_pos: usize = 0;

        for &m in matches {
            // Matches are sorted by replaced span; those at or beyond the
            // committed region belong to the carry window — stop here.
            let (span_start, span_end) = m.span();
            if span_start >= committed.len() {
                break;
            }

            // Emit bytes before the replaced span verbatim. This includes
            // the match's own leading context (key names, prefixes); full
            // matches may overlap, replaced spans never do.
            output_buf.extend_from_slice(&committed[last_end..span_start]);

            // Advance newline counter from previous scan position to the
            // secret, then emit the match location to the caller.
            newlines_in_committed += count_newlines(&committed[newline_scan_pos..span_start]);
            newline_scan_pos = span_start;
            on_match(MatchLocation {
                line: newlines_before_window + newlines_in_committed + 1,
                byte_offset: window_file_offset + span_start as u64,
                pattern: self.patterns[m.pattern_idx].label.clone(),
            });

            let pattern = &self.patterns[m.pattern_idx];

            // Validate capture bounds before use. This should not happen with
            // correct regex patterns; if it does, fail closed by falling back
            // to full-match replacement below — never emit the match verbatim.
            let capture = m.capture.filter(|&(cap_start, cap_end)| {
                cap_start >= m.start && cap_end <= m.end && cap_start <= cap_end
            });
            if m.capture.is_some() && capture.is_none() {
                let (cap_start, cap_end) = m.capture.unwrap_or_default();
                tracing::warn!(
                    pattern = %pattern.label,
                    m_start = m.start,
                    m_end = m.end,
                    cap_start,
                    cap_end,
                    "capture group bounds outside match bounds — replacing full match"
                );
            }

            // Replace only the span: the capture group when the pattern has
            // one (surrounding context — delimiters, key names, prefixes the
            // pattern anchors on — is emitted verbatim as ordinary bytes),
            // else the full match (e.g. `glpat-[...]`, where the match IS
            // the secret, or invalid capture bounds, failed closed above).
            let secret = String::from_utf8_lossy(&committed[span_start..span_end]);
            let replacement = self.store.get_or_insert(&pattern.category, &secret)?;
            output_buf.extend_from_slice(replacement.as_bytes());

            last_end = span_end;

            stats.matches_found += 1;
            stats.replacements_applied += 1;
            pattern_counts[m.pattern_idx] += 1;
        }

        // Emit the trailing non-matching tail.
        output_buf.extend_from_slice(&committed[last_end..]);

        Ok(())
    }
}

/// Second selection pass (see `find_matches`): re-admit each match the first
/// pass dropped whose replaced span overlaps no replaced span already chosen,
/// then re-sort `selected` by replaced span.
pub(super) fn readmit_deferred(scratch: &mut ScanScratch) {
    if scratch.deferred.is_empty() {
        return;
    }
    scratch.deferred.sort_unstable_by(|a, b| {
        let (a0, a1) = a.span();
        let (b0, b1) = b.span();
        a0.cmp(&b0)
            .then_with(|| (b1 - b0).cmp(&(a1 - a0)))
            .then_with(|| a.pattern_idx.cmp(&b.pattern_idx))
    });
    let chosen = scratch.selected.len();
    let mut p = 0;
    let mut extra_end = 0;
    for i in 0..scratch.deferred.len() {
        let d = scratch.deferred[i];
        let (ds, de) = d.span();
        if ds < extra_end {
            continue;
        }
        // First-pass picks are sorted with disjoint spans: skip those ending
        // at or before `ds`, then test the next one for overlap.
        while p < chosen && scratch.selected[p].span().1 <= ds {
            p += 1;
        }
        if p < chosen && scratch.selected[p].span().0 < de {
            continue;
        }
        extra_end = de;
        scratch.selected.push(d);
    }
    if scratch.selected.len() > chosen {
        scratch.selected.sort_unstable_by_key(|m| m.span().0);
    }
}

impl StreamScanner {
    /// The span a regex match replaces (its capture, or the whole match),
    /// or `None` to drop the match.
    ///
    /// What is inside a quoted capture is replaced, not the quotes:
    /// `password = "s3cr3t"` must stay a quoted TOML/YAML string. A
    /// key-value value loses trailing structure (see [`kv_value_end`]).
    /// A key-value or auth-token match whose value is already a
    /// replacement this store produced (in any category: the structured
    /// pass may have used another one) is dropped, since replacing the
    /// replacement would give one secret two tokens. Other categories are
    /// not checked: their short format-preserving replacements (an IP
    /// address) could equal a real value elsewhere in the input.
    fn replacement_span(
        &self,
        pattern_idx: usize,
        window: &[u8],
        full: (usize, usize),
        capture: Option<(usize, usize)>,
    ) -> Option<(usize, usize)> {
        let pattern = &self.patterns[pattern_idx];
        let (s, mut e) = capture.map_or(full, |span| unquote_span(window, span));
        let is_kv = pattern.label.ends_with(KV_LABEL_SUFFIX);
        if is_kv {
            e = kv_value_end(window, s, e);
        }
        if (is_kv || pattern.category == Category::AuthToken)
            && std::str::from_utf8(&window[s..e]).is_ok_and(|v| self.store.is_replacement(v))
        {
            return None;
        }
        Some((s, e))
    }
}

/// Shrink `span` by one byte at each end when it is wrapped in matching
/// quotes (`"…"`, `'…'`, `` `…` ``), so a replacement keeps the quoting of
/// the value it replaces.
fn unquote_span(window: &[u8], (start, end): (usize, usize)) -> (usize, usize) {
    if end >= start + 3 {
        let (first, last) = (window[start], window[end - 1]);
        if first == last && matches!(first, b'"' | b'\'' | b'`') {
            return (start + 1, end - 1);
        }
    }
    (start, end)
}

/// Net count of `open` minus `close` bytes in `bytes`.
fn depth(bytes: &[u8], open: u8, close: u8) -> isize {
    bytes.iter().fold(0isize, |d, &c| {
        d + isize::from(c == open) - isize::from(c == close)
    })
}

/// End of a key-value match's value `window[start..end]` once trailing
/// structure that belongs to the surrounding text is dropped:
///
/// - a closing `}`/`]` that the value did not open itself, when an opener
///   for it sits earlier on the same line (`{password=s3cr3t}`, a YAML
///   flow collection). `${VAR}` keeps its brace, and a plain-text password
///   that really ends in `}` is replaced whole;
/// - an unpaired trailing backslash right before a quote: it escapes the
///   quote that ends the surrounding string (`"…password=s3cr3t\"…"` in
///   JSON). Elsewhere a trailing backslash is part of the password.
///
/// Replacing those would corrupt the file the value sits in. Never returns
/// `start`: a value made only of such bytes is replaced whole.
fn kv_value_end(window: &[u8], start: usize, end: usize) -> usize {
    let line_start = window[..start]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |i| i + 1);
    let prefix = &window[line_start..start];
    let mut open_braces = depth(prefix, b'{', b'}');
    let mut open_brackets = depth(prefix, b'[', b']');
    let mut e = end;
    while e > start + 1 {
        let value = &window[start..e];
        let last = value[value.len() - 1];
        let closes_outer = match last {
            b'}' if open_braces > 0 && depth(value, b'{', b'}') < 0 => {
                open_braces -= 1;
                true
            }
            b']' if open_brackets > 0 && depth(value, b'[', b']') < 0 => {
                open_brackets -= 1;
                true
            }
            b'\\' => {
                let run = value.iter().rev().take_while(|&&b| b == b'\\').count();
                run % 2 == 1 && matches!(window.get(e), Some(b'"' | b'\''))
            }
            _ => false,
        };
        if !closes_outer {
            break;
        }
        e -= 1;
    }
    e
}

#[cfg(test)]
mod tests {
    use super::{kv_value_end, unquote_span};

    /// The replaced part of the value that starts right after `=`.
    fn value(line: &str) -> &str {
        let start = line.find('=').unwrap() + 1;
        let end = line[start..]
            .find(['"', ' ', '\n'])
            .map_or(line.len(), |i| start + i);
        &line[start..kv_value_end(line.as_bytes(), start, end)]
    }

    #[test]
    fn kv_values_drop_only_structure_of_the_surrounding_text() {
        // Structure opened before the key is left alone.
        assert_eq!(value("{password=s3cr3t}"), "s3cr3t");
        assert_eq!(value("[{password=s3cr3t}]"), "s3cr3t");
        assert_eq!(value(r#""run \"password=s3cr3t\"""#), "s3cr3t");
        // A password that really ends in these bytes is replaced whole.
        assert_eq!(value("password=s3cr3t}"), "s3cr3t}");
        assert_eq!(value("password=s3cr3t]"), "s3cr3t]");
        assert_eq!(value(r"password=s3cr3t\"), r"s3cr3t\");
        assert_eq!(value(r"password=x}\}\}\"), r"x}\}\}\");
        assert_eq!(value("{password=}}}}"), "}}}");
        // Escaped backslashes and the value's own brackets stay.
        assert_eq!(value(r#""password=s3cr3t\\""#), r"s3cr3t\\");
        assert_eq!(value("{password=${db.password}}"), "${db.password}");
        assert_eq!(value("{password=a[0]}"), "a[0]");
        // An opener on an earlier line does not count.
        assert_eq!(value("{\npassword=s3cr3t}"), "s3cr3t}");
    }

    #[test]
    fn quoted_spans_lose_their_quotes() {
        let w = br#"a="x1" b='y2' c=`z3` d="q' e="""#;
        let span = |s: &str| {
            let i = w.windows(s.len()).position(|x| x == s.as_bytes()).unwrap();
            let (a, b) = unquote_span(w, (i, i + s.len()));
            std::str::from_utf8(&w[a..b]).unwrap().to_owned()
        };
        assert_eq!(span(r#""x1""#), "x1");
        assert_eq!(span("'y2'"), "y2");
        assert_eq!(span("`z3`"), "z3");
        assert_eq!(span(r#""q'"#), r#""q'"#);
        assert_eq!(span(r#""""#), r#""""#);
    }
}
