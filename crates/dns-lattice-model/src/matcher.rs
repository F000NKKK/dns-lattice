//! A zone/domain matcher with deterministic exact/suffix/wildcard
//! precedence.
//!
//! # Precedence
//!
//! Matching is case-insensitive. An exact rule beats every suffix and
//! wildcard rule. Between suffix rules, or between wildcard rules, the rule
//! with the most labels wins. Equal kind and label-count ties retain
//! insertion order: the first inserted rule wins.
//!
//! ```
//! use dns_lattice_model::{DomainMatcher, DomainPattern, Name};
//!
//! let mut matcher = DomainMatcher::new();
//! matcher.insert(DomainPattern::wildcard(Name::from_ascii("example.com")?), "wildcard");
//! matcher.insert(DomainPattern::suffix(Name::from_ascii("example.com")?), "suffix");
//! matcher.insert(DomainPattern::suffix(Name::from_ascii("api.example.com")?), "specific suffix");
//! matcher.insert(DomainPattern::exact(Name::from_ascii("api.example.com")?), "exact");
//!
//! assert_eq!(matcher.resolve(&Name::from_ascii("API.EXAMPLE.COM")?), Some(&"exact"));
//! assert_eq!(matcher.resolve(&Name::from_ascii("v1.api.example.com")?), Some(&"specific suffix"));
//! # Ok::<(), dns_lattice_core::Error>(())
//! ```

use std::collections::{HashMap, hash_map::Entry};

use dns_lattice_core::{Error, Result};

use super::message::Name;

/// A single domain-matching rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainPattern {
    /// Matches only this exact name (case-insensitive).
    Exact(Name),
    /// Matches this name and any subdomain (e.g. `example.com` matches
    /// `example.com` and `foo.example.com`, not `notexample.com`).
    Suffix(Name),
    /// Matches subdomains of this name only (e.g. `*.example.com` matches
    /// `foo.example.com`, not `example.com` itself). Only a single leading
    /// `*` label is supported.
    Wildcard(Name),
}

impl DomainPattern {
    /// Constructs an exact-match pattern.
    pub fn exact(name: Name) -> Self {
        DomainPattern::Exact(name)
    }

    /// Constructs a suffix-match pattern.
    pub fn suffix(name: Name) -> Self {
        DomainPattern::Suffix(name)
    }

    /// Constructs a wildcard-match pattern.
    pub fn wildcard(name: Name) -> Self {
        DomainPattern::Wildcard(name)
    }

    /// Parses a pattern from its presentation form: a leading `"*."`
    /// produces a [`Wildcard`](DomainPattern::Wildcard) pattern over the
    /// remainder; any other `*` is rejected as
    /// [`Error::WildcardPosition`]; anything else produces a
    /// [`Suffix`](DomainPattern::Suffix) pattern.
    pub fn parse(s: &str) -> Result<Self> {
        if let Some(rest) = s.strip_prefix("*.") {
            if rest.contains('*') {
                return Err(Error::WildcardPosition);
            }
            return Ok(DomainPattern::Wildcard(Name::from_ascii(rest)?));
        }
        if s.contains('*') {
            return Err(Error::WildcardPosition);
        }
        Ok(DomainPattern::Suffix(Name::from_ascii(s)?))
    }

    /// Whether `candidate` matches this pattern.
    pub fn matches(&self, candidate: &Name) -> bool {
        match self {
            DomainPattern::Exact(name) => candidate == name,
            DomainPattern::Suffix(name) => candidate.ends_with(name),
            DomainPattern::Wildcard(name) => {
                candidate.label_count() > name.label_count() && candidate.ends_with(name)
            }
        }
    }

    /// `(kind rank, matched-name label count)`, compared lexicographically:
    /// exact (2) beats suffix (1) beats wildcard (0); within a kind, more
    /// labels is more specific.
    #[cfg(test)]
    fn specificity(&self) -> (u8, usize) {
        match self {
            DomainPattern::Exact(name) => (2, name.label_count()),
            DomainPattern::Suffix(name) => (1, name.label_count()),
            DomainPattern::Wildcard(name) => (0, name.label_count()),
        }
    }
}

// Most patterns are unique. Only duplicate rules need an auxiliary
// allocation; the first value stays inline and always wins ties.
#[derive(Debug, Clone)]
struct RuleValues<T> {
    first: T,
    duplicates: Vec<T>,
}

impl<T> RuleValues<T> {
    fn extend_into<'a>(&'a self, output: &mut Vec<&'a T>) {
        output.push(&self.first);
        output.extend(&self.duplicates);
    }
}

type Index<T> = HashMap<Box<[u8]>, RuleValues<T>>;

/// Canonical keys are already label-aligned. Walk only complete suffixes,
/// longest first, including the empty root key at the end.
fn suffixes(wire: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::successors(Some(wire), |&key| {
        let &len = key.first()?;
        let rest = &key[usize::from(len) + 1..];
        Some(if rest.len() == 1 { &[][..] } else { rest })
    })
}

/// A precedence-ordered collection of domain patterns mapped to a payload
/// `T`. Matching is case-insensitive and precedence is:
///
/// 1. Exact beats suffix beats wildcard beats no match.
/// 2. Within the same kind, a longer (more specific) match wins.
/// 3. A tie at equal kind and specificity is broken by insertion order:
///    the first-inserted rule wins.
///
/// Lookup uses borrowed canonical suffixes rather than scanning rules.
/// The number of hash lookups is bounded by the query's label count,
/// independently of the number of rules. No lookup allocates except the
/// caller-owned diagnostic output of `resolve_all`.
#[derive(Debug, Clone)]
pub struct DomainMatcher<T> {
    exact: Index<T>,
    suffix: Index<T>,
    wildcard: Index<T>,
}

impl<T> DomainMatcher<T> {
    /// Creates an empty matcher.
    pub fn new() -> Self {
        Self {
            exact: HashMap::new(),
            suffix: HashMap::new(),
            wildcard: HashMap::new(),
        }
    }

    /// Adds a rule. Later calls with an equally specific, equally kinded
    /// pattern lose ties to earlier ones.
    pub fn insert(&mut self, pattern: DomainPattern, value: T) {
        let (index, name) = match pattern {
            DomainPattern::Exact(name) => (&mut self.exact, name),
            DomainPattern::Suffix(name) => (&mut self.suffix, name),
            DomainPattern::Wildcard(name) => (&mut self.wildcard, name),
        };
        match index.entry(name.into_canonical_key()) {
            Entry::Vacant(entry) => {
                entry.insert(RuleValues {
                    first: value,
                    duplicates: Vec::new(),
                });
            }
            Entry::Occupied(mut entry) => entry.get_mut().duplicates.push(value),
        }
    }

    /// Returns the highest-precedence matching rule's value, or `None` if
    /// no rule matches.
    pub fn resolve(&self, name: &Name) -> Option<&T> {
        let mut buffer = [0; 255];
        let key = name.canonical_key(&mut buffer);
        if let Some(values) = self.exact.get(key) {
            return Some(&values.first);
        }
        if !self.suffix.is_empty() {
            for suffix in suffixes(key) {
                if let Some(values) = self.suffix.get(suffix) {
                    return Some(&values.first);
                }
            }
        }
        if !self.wildcard.is_empty() {
            // A wildcard must match a strict subdomain, not its own apex.
            for suffix in suffixes(key).skip(1) {
                if let Some(values) = self.wildcard.get(suffix) {
                    return Some(&values.first);
                }
            }
        }
        None
    }

    /// Returns every matching rule's value, in precedence order, for
    /// diagnostics and tests.
    pub fn resolve_all(&self, name: &Name) -> Vec<&T> {
        let mut buffer = [0; 255];
        let key = name.canonical_key(&mut buffer);
        let mut output = Vec::new();
        if let Some(values) = self.exact.get(key) {
            values.extend_into(&mut output);
        }
        if !self.suffix.is_empty() {
            for suffix in suffixes(key) {
                if let Some(values) = self.suffix.get(suffix) {
                    values.extend_into(&mut output);
                }
            }
        }
        if !self.wildcard.is_empty() {
            for suffix in suffixes(key).skip(1) {
                if let Some(values) = self.wildcard.get(suffix) {
                    values.extend_into(&mut output);
                }
            }
        }
        output
    }
}

impl<T> Default for DomainMatcher<T> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    #[test]
    fn exact_beats_suffix_beats_wildcard() {
        let mut m = DomainMatcher::new();
        m.insert(DomainPattern::wildcard(n("example.com")), "wildcard");
        m.insert(DomainPattern::suffix(n("example.com")), "suffix");
        m.insert(DomainPattern::exact(n("foo.example.com")), "exact");
        assert_eq!(m.resolve(&n("foo.example.com")), Some(&"exact"));
    }

    #[test]
    fn suffix_beats_wildcard_without_exact() {
        let mut m = DomainMatcher::new();
        m.insert(DomainPattern::wildcard(n("example.com")), "wildcard");
        m.insert(DomainPattern::suffix(n("example.com")), "suffix");
        assert_eq!(m.resolve(&n("foo.example.com")), Some(&"suffix"));
    }

    #[test]
    fn suffix_matches_its_own_apex() {
        let mut m = DomainMatcher::new();
        m.insert(DomainPattern::suffix(n("example.com")), "suffix");
        assert_eq!(m.resolve(&n("example.com")), Some(&"suffix"));
    }

    #[test]
    fn wildcard_does_not_match_its_own_apex() {
        let mut m = DomainMatcher::new();
        m.insert(DomainPattern::wildcard(n("example.com")), "wildcard");
        assert_eq!(m.resolve(&n("example.com")), None);
    }

    #[test]
    fn wildcard_matches_strict_subdomain() {
        let mut m = DomainMatcher::new();
        m.insert(DomainPattern::wildcard(n("example.com")), "wildcard");
        assert_eq!(m.resolve(&n("foo.example.com")), Some(&"wildcard"));
    }

    #[test]
    fn longer_suffix_wins_over_shorter() {
        let mut m = DomainMatcher::new();
        m.insert(DomainPattern::suffix(n("example.com")), "short");
        m.insert(DomainPattern::suffix(n("foo.example.com")), "long");
        assert_eq!(m.resolve(&n("bar.foo.example.com")), Some(&"long"));
    }

    #[test]
    fn tie_is_broken_by_insertion_order() {
        let mut first_wins = DomainMatcher::new();
        first_wins.insert(DomainPattern::suffix(n("example.com")), "a");
        first_wins.insert(DomainPattern::suffix(n("example.com")), "b");
        assert_eq!(first_wins.resolve(&n("example.com")), Some(&"a"));

        let mut order_flipped = DomainMatcher::new();
        order_flipped.insert(DomainPattern::suffix(n("example.com")), "b");
        order_flipped.insert(DomainPattern::suffix(n("example.com")), "a");
        assert_eq!(order_flipped.resolve(&n("example.com")), Some(&"b"));
    }

    #[test]
    fn no_match_returns_none() {
        let mut m: DomainMatcher<&str> = DomainMatcher::new();
        m.insert(DomainPattern::suffix(n("example.com")), "suffix");
        assert_eq!(m.resolve(&n("example.org")), None);
    }

    #[test]
    fn root_suffix_is_a_catch_all() {
        let mut m = DomainMatcher::new();
        m.insert(DomainPattern::suffix(Name::root()), "default");
        m.insert(DomainPattern::suffix(n("example.com")), "specific");
        assert_eq!(m.resolve(&n("anything.at.all")), Some(&"default"));
        assert_eq!(m.resolve(&n("foo.example.com")), Some(&"specific"));
    }

    #[test]
    fn parse_rejects_wildcard_not_in_leftmost_position() {
        assert_eq!(
            DomainPattern::parse("foo.*.example.com").unwrap_err(),
            Error::WildcardPosition
        );
        assert_eq!(
            DomainPattern::parse("*.*.example.com").unwrap_err(),
            Error::WildcardPosition
        );
    }

    #[test]
    fn parse_produces_wildcard_and_suffix() {
        assert_eq!(
            DomainPattern::parse("*.example.com").unwrap(),
            DomainPattern::wildcard(n("example.com"))
        );
        assert_eq!(
            DomainPattern::parse("example.com").unwrap(),
            DomainPattern::suffix(n("example.com"))
        );
    }

    #[test]
    fn matching_is_case_insensitive() {
        let mut m = DomainMatcher::new();
        m.insert(DomainPattern::suffix(n("EXAMPLE.com")), "suffix");
        assert_eq!(m.resolve(&n("foo.example.COM")), Some(&"suffix"));
    }

    #[test]
    fn resolve_all_orders_by_precedence() {
        let mut m = DomainMatcher::new();
        m.insert(DomainPattern::wildcard(n("example.com")), "wildcard");
        m.insert(DomainPattern::suffix(n("example.com")), "suffix");
        m.insert(DomainPattern::exact(n("foo.example.com")), "exact");
        assert_eq!(
            m.resolve_all(&n("foo.example.com")),
            vec![&"exact", &"suffix", &"wildcard"]
        );
    }

    #[test]
    fn indexed_lookup_matches_linear_reference_including_duplicates() {
        let mut matcher = DomainMatcher::new();
        let mut reference = Vec::new();
        for domain in [
            ".",
            "test",
            "example.test",
            "API.EXAMPLE.TEST",
            "api.example.test",
        ] {
            for kind in 0..3 {
                for _ in 0..3 {
                    let name = n(domain);
                    let pattern = match kind {
                        0 => DomainPattern::exact(name),
                        1 => DomainPattern::suffix(name),
                        _ => DomainPattern::wildcard(name),
                    };
                    let value = reference.len();
                    matcher.insert(pattern.clone(), value);
                    reference.push((pattern, value));
                }
            }
        }
        // Unrelated rules must not affect priority or duplicate ordering.
        for index in 0..1000 {
            let pattern = DomainPattern::suffix(n(&format!("host-{index}.other")));
            let value = reference.len();
            matcher.insert(pattern.clone(), value);
            reference.push((pattern, value));
        }
        for domain in [
            ".",
            "test",
            "EXAMPLE.TEST",
            "api.example.test",
            "v1.API.EXAMPLE.TEST",
            "notexample.test",
            "host-500.other",
            "child.host-500.other",
            "unknown.invalid",
        ] {
            let candidate = n(domain);
            let mut expected: Vec<_> = reference
                .iter()
                .filter(|(pattern, _)| pattern.matches(&candidate))
                .collect();
            expected.sort_by_key(|(pattern, _)| std::cmp::Reverse(pattern.specificity()));
            let expected: Vec<_> = expected.into_iter().map(|(_, value)| value).collect();
            assert_eq!(matcher.resolve_all(&candidate), expected, "{domain}");
            assert_eq!(
                matcher.resolve(&candidate),
                expected.first().copied(),
                "{domain}"
            );
        }
    }

    #[test]
    fn maximum_depth_and_root_wildcard_use_only_label_aligned_suffixes() {
        let input = ["a"; 127].join(".");
        let full = n(&input);
        let suffix = n(&["a"; 126].join("."));
        let mut matcher = DomainMatcher::new();
        matcher.insert(DomainPattern::wildcard(Name::root()), 1);
        matcher.insert(DomainPattern::wildcard(full.clone()), 2);
        matcher.insert(DomainPattern::wildcard(suffix), 3);
        assert_eq!(matcher.resolve(&full), Some(&3));
        assert_eq!(matcher.resolve_all(&full), vec![&3, &1]);
        assert_eq!(matcher.resolve(&Name::root()), None);
        matcher.insert(DomainPattern::suffix(Name::root()), 4);
        assert_eq!(matcher.resolve(&full), Some(&4));
        matcher.insert(DomainPattern::exact(full.clone()), 5);
        assert_eq!(matcher.resolve(&full), Some(&5));
        assert_eq!(matcher.resolve_all(&full), vec![&5, &4, &3, &1]);
    }

    #[test]
    fn matcher_accepts_binary_labels_and_move_only_values() {
        use super::super::message::decode_name;

        struct MoveOnly(u32);
        let pattern = decode_name(&[2, b'A', 0xff, 0], &mut 0).unwrap();
        let candidate = decode_name(&[1, b'x', 2, b'a', 0xff, 0], &mut 0).unwrap();
        let mut matcher = DomainMatcher::new();
        matcher.insert(DomainPattern::suffix(pattern), MoveOnly(7));
        assert_eq!(matcher.resolve(&candidate).map(|value| value.0), Some(7));
        let other = decode_name(&[4, b'x', 2, b'a', 0xff, 0], &mut 0).unwrap();
        assert!(matcher.resolve(&other).is_none());
    }

    #[test]
    fn generated_precedence_cases_agree_with_resolve_all() {
        // A deterministic property-style corpus: changing rule insertion
        // order must not change kind/specificity precedence, while `resolve`
        // must always agree with the first diagnostic match.
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let rules = [
                (DomainPattern::wildcard(n("example.test")), "wildcard"),
                (DomainPattern::suffix(n("api.example.test")), "suffix"),
                (DomainPattern::exact(n("api.example.test")), "exact"),
            ];
            let mut matcher = DomainMatcher::new();
            for index in order {
                let (pattern, value) = &rules[index];
                matcher.insert(pattern.clone(), *value);
            }

            for (candidate, expected) in [
                ("API.EXAMPLE.TEST", Some("exact")),
                ("v1.api.example.test", Some("suffix")),
                ("worker.example.test", Some("wildcard")),
                ("example.test", None),
                ("example.invalid", None),
            ] {
                let resolved = matcher.resolve(&n(candidate));
                assert_eq!(resolved.copied(), expected, "candidate {candidate}");
                assert_eq!(
                    resolved,
                    matcher.resolve_all(&n(candidate)).first().copied()
                );
            }
        }
    }
}
