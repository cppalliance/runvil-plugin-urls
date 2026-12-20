//! RFC 3986 validation, syntax-based normalization, canonicalization,
//! deduplication, and relative-reference resolution backed by `fluent-uri`.

use std::collections::HashSet;

use fluent_uri::component::Scheme;
use fluent_uri::normalize::Normalizer;
use fluent_uri::{Uri, UriRef};

use crate::model::UrlError;

/// Exact lowercase query parameter names stripped by [`canonicalize_url`].
const TRACKING_PARAMS: &[&str] = &[
    "fbclid",
    "gclid",
    "srsltid",
    "msclkid",
    "yclid",
    "igshid",
    "igsh",
    "gbraid",
    "wbraid",
    "twclid",
    "ttclid",
    "li_fat_id",
    "_hsenc",
    "_hsmi",
    "mkt_tok",
    "mc_cid",
    "mc_eid",
];

/// Options controlling [`dedup_urls`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DedupOpts {
    /// Canonicalize each URL via [`canonicalize_url`] (`true`) instead of
    /// applying lossless [`normalize_url`] (`false`).
    pub(crate) canonicalize: bool,
    /// Skip invalid URLs (`true`) instead of returning an error (`false`).
    pub(crate) drop_invalid: bool,
}

impl Default for DedupOpts {
    fn default() -> Self {
        Self {
            canonicalize: true,
            drop_invalid: false,
        }
    }
}

/// Validates `input` as an RFC 3986 URI or relative reference.
///
/// # Errors
/// Returns [`UrlError`] naming the byte offset and syntax error kind when
/// `input` is invalid.
pub(crate) fn validate_url(input: &str) -> Result<(), UrlError> {
    UriRef::parse(input)
        .map(|_| ())
        .map_err(|err| UrlError::new(format!("invalid URL at byte {}: {err}", err.index())))
}

/// Applies RFC 3986 section 6.2.2 syntax-based normalization to `input`,
/// preserving explicit ports (matching Boost.URL).
///
/// # Errors
/// Returns [`UrlError`] if `input` is not a valid RFC 3986 URI-reference.
pub(crate) fn normalize_url(input: &str) -> Result<String, UrlError> {
    let uri = UriRef::parse(input)
        .map_err(|err| UrlError::new(format!("invalid URL at byte {}: {err}", err.index())))?;
    let normalized = Normalizer::new()
        .default_port_with(|_| None)
        .normalize(&uri)
        .map_err(|err| UrlError::new(format!("cannot normalize URL: {err}")))?;
    Ok(normalized.into_string())
}

/// Resolves an RFC 3986 relative reference `reference` against an absolute
/// `base` URI (RFC 3986 section 5.2), stripping any fragment from `base`.
///
/// # Errors
/// Returns [`UrlError`] if `base` is not a valid absolute URI, `reference`
/// is not a valid URI-reference, or resolution fails (for example against an
/// opaque base URI).
pub(crate) fn resolve_url(base: &str, reference: &str) -> Result<String, UrlError> {
    let base_uri = Uri::parse(base)
        .map_err(|err| UrlError::new(format!("invalid base URL at byte {}: {err}", err.index())))?;
    let base_no_frag = base_uri.strip_fragment();
    let ref_uri = UriRef::parse(reference).map_err(|err| {
        UrlError::new(format!(
            "invalid reference URL at byte {}: {err}",
            err.index()
        ))
    })?;
    let resolved = ref_uri
        .resolve_against(&base_no_frag)
        .map_err(|err| UrlError::new(format!("cannot resolve URL: {err}")))?;
    Ok(resolved.into_string())
}

/// Canonicalizes `input` for URL comparison and deduplication:
///
/// 1. Applies RFC 3986 section 6.2.2 syntax-based normalization.
/// 2. Strips any `#fragment`.
/// 3. Strips default ports on `http` (`:80`) and `https` (`:443`).
/// 4. Normalizes an empty authority path on `http` and `https` to `/`.
/// 5. Strips unambiguous tracking query parameters (`utm_*` and
///    [`TRACKING_PARAMS`], matched ASCII case-insensitively) and empty `&`
///    segments, omitting `?` when no parameters remain.
///
/// # Errors
/// Returns [`UrlError`] if `input` is not a valid RFC 3986 URI-reference.
pub(crate) fn canonicalize_url(input: &str) -> Result<String, UrlError> {
    let uri = UriRef::parse(input)
        .map_err(|err| UrlError::new(format!("invalid URL at byte {}: {err}", err.index())))?;
    let no_frag = uri.strip_fragment();
    let normalized = Normalizer::new()
        .default_port_with(http_default_port)
        .normalize(&no_frag)
        .map_err(|err| UrlError::new(format!("cannot canonicalize URL: {err}")))?;

    let needs_root_slash = normalized
        .scheme()
        .is_some_and(|s| matches!(s.as_str(), "http" | "https"))
        && normalized.has_authority()
        && normalized.path().is_empty();

    let Some(raw_query) = normalized.query() else {
        let mut out = normalized.into_string();
        if needs_root_slash {
            out.push('/');
        }
        return Ok(out);
    };

    let query_str = raw_query.as_str();
    let full = normalized.as_str();
    let base_end = full.len() - query_str.len() - 1;
    let mut out = String::with_capacity(full.len() + usize::from(needs_root_slash));
    out.push_str(&full[..base_end]);
    if needs_root_slash {
        out.push('/');
    }

    let mut wrote_any = false;
    for segment in query_str.split('&') {
        if segment.is_empty() {
            continue;
        }
        let raw_key = segment.split_once('=').map_or(segment, |(k, _)| k);
        if is_tracking_param(raw_key) {
            continue;
        }
        out.push(if wrote_any { '&' } else { '?' });
        out.push_str(segment);
        wrote_any = true;
    }

    Ok(out)
}

/// Deduplicates `inputs` in first-seen order using [`canonicalize_url`] when
/// `opts.canonicalize` is `true`, or [`normalize_url`] when `false`.
///
/// # Errors
/// When `opts.drop_invalid` is `false`, returns [`UrlError`] naming the
/// 1-based index of the first invalid URL.
pub(crate) fn dedup_urls<S: AsRef<str>>(
    inputs: &[S],
    opts: DedupOpts,
) -> Result<Vec<String>, UrlError> {
    let mut seen = HashSet::with_capacity(inputs.len());
    let mut out = Vec::with_capacity(inputs.len());
    let transform = if opts.canonicalize {
        canonicalize_url
    } else {
        normalize_url
    };

    for (zero_idx, raw) in inputs.iter().enumerate() {
        match transform(raw.as_ref()) {
            Ok(url) => {
                if seen.insert(url.clone()) {
                    out.push(url);
                }
            }
            Err(err) => {
                if !opts.drop_invalid {
                    let idx = zero_idx + 1;
                    return Err(UrlError::new(format!(
                        "invalid URL at index {idx}: {}",
                        err.message()
                    )));
                }
            }
        }
    }

    Ok(out)
}

/// Returns the default port stripped during canonicalization (`80` for `http`,
/// `443` for `https`, and `None` for all other schemes).
fn http_default_port(scheme: &Scheme) -> Option<u16> {
    if scheme.as_str().eq_ignore_ascii_case("http") {
        Some(80)
    } else if scheme.as_str().eq_ignore_ascii_case("https") {
        Some(443)
    } else {
        None
    }
}

/// Returns `true` when `key` is an unambiguous tracking parameter name
/// (`utm_*` or one of [`TRACKING_PARAMS`], matched ASCII case-insensitively).
fn is_tracking_param(key: &str) -> bool {
    if key
        .as_bytes()
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"utm_"))
    {
        return true;
    }
    TRACKING_PARAMS
        .iter()
        .any(|name| key.eq_ignore_ascii_case(name))
}

#[cfg(test)]
mod tests {
    use super::{
        DedupOpts, canonicalize_url, dedup_urls, normalize_url, resolve_url, validate_url,
    };

    #[test]
    fn validates_absolute_and_relative_references() {
        assert_eq!(validate_url("https://example.com/a?b=1#c"), Ok(()));
        assert_eq!(validate_url("/relative/path?x=1"), Ok(()));
        assert_eq!(validate_url("//example.com/net-path"), Ok(()));
        assert!(validate_url("http://[::1").is_err());
        assert!(validate_url("http://example.com/bad space").is_err());
    }

    #[test]
    fn normalizes_syntax_without_stripping_explicit_ports() {
        assert_eq!(
            normalize_url("HTTP://ExAmPlE.com:80/a/b/../c/%7euser/%2f").unwrap(),
            "http://example.com:80/a/c/~user/%2F"
        );
        assert_eq!(
            normalize_url("http://[2001:0db8:0000:0000::0001]/").unwrap(),
            "http://[2001:db8::1]/"
        );
        assert!(normalize_url("http://[::1").is_err());
    }

    #[test]
    fn resolves_relative_references_against_base() {
        let base = "http://a/b/c/d;p?q#frag";
        assert_eq!(resolve_url(base, "g").unwrap(), "http://a/b/c/g");
        assert_eq!(resolve_url(base, "/g").unwrap(), "http://a/g");
        assert_eq!(resolve_url(base, "//g").unwrap(), "http://g");
        assert_eq!(resolve_url(base, "?y").unwrap(), "http://a/b/c/d;p?y");
        assert_eq!(resolve_url(base, "#s").unwrap(), "http://a/b/c/d;p?q#s");
        assert_eq!(resolve_url(base, "../g").unwrap(), "http://a/b/g");
        assert_eq!(
            resolve_url(base, "https://other/x").unwrap(),
            "https://other/x"
        );
        assert!(resolve_url("/not-a-base", "g").is_err());
        assert!(resolve_url("mailto:user@example.com", "g").is_err());
    }

    #[test]
    fn canonicalizes_syntax_ports_root_paths_and_fragments() {
        assert_eq!(
            canonicalize_url("HTTP://ExAmPlE.com:80/a/b/../c/%7euser/%2f#sec").unwrap(),
            "http://example.com/a/c/~user/%2F"
        );
        assert_eq!(
            canonicalize_url("HTTPS://[2001:0db8:0000:0000::0001]:443#top").unwrap(),
            "https://[2001:db8::1]/"
        );
        assert_eq!(
            canonicalize_url("https://example.com").unwrap(),
            "https://example.com/"
        );
        assert_eq!(
            canonicalize_url("http://example.com:8080#frag").unwrap(),
            "http://example.com:8080/"
        );
        // Cross-scheme non-default ports and non-http(s) default ports stay intact.
        assert_eq!(
            canonicalize_url("http://example.com:443/x").unwrap(),
            "http://example.com:443/x"
        );
        assert_eq!(
            canonicalize_url("https://example.com:80/x").unwrap(),
            "https://example.com:80/x"
        );
        assert_eq!(
            canonicalize_url("ftp://example.com:21").unwrap(),
            "ftp://example.com:21"
        );
        assert!(canonicalize_url("http://[::1").is_err());
    }

    #[test]
    fn canonicalizes_tracking_params_empty_segments_and_relative_refs() {
        assert_eq!(
            canonicalize_url(
                "https://example.com?utm_source=news&id=D000031992&&FBCLID=1&page=2&srsltid=2#"
            )
            .unwrap(),
            "https://example.com/?id=D000031992&page=2"
        );

        let all_trackers = "https://example.com/p?\
            UTM_Medium=cpc&fbclid=1&gclid=2&srsltid=3&msclkid=4&yclid=5&\
            igshid=6&igsh=7&gbraid=8&wbraid=9&twclid=10&ttclid=11&\
            li_fat_id=12&_hsenc=13&_hsmi=14&mkt_tok=15&mc_cid=16&mc_eid=17&\
            %75%74%6d%5fterm=18&&";
        assert_eq!(
            canonicalize_url(all_trackers).unwrap(),
            "https://example.com/p"
        );

        // Bare `?` and near-miss parameter names.
        assert_eq!(
            canonicalize_url("https://example.com/p?").unwrap(),
            "https://example.com/p"
        );
        assert_eq!(
            canonicalize_url("https://example.com/p?utm=keep&fbclid_2=keep&flag").unwrap(),
            "https://example.com/p?utm=keep&fbclid_2=keep&flag"
        );

        // Relative references preserve relative structure while stripping trackers and `#`.
        assert_eq!(
            canonicalize_url("../docs/%7eintro?utm_campaign=x&page=2#s1").unwrap(),
            "../docs/~intro?page=2"
        );
        assert_eq!(
            canonicalize_url("/search?gclid=abc&msclkid=def#top").unwrap(),
            "/search"
        );
        assert_eq!(canonicalize_url("?igshid=abc#top").unwrap(), "");
    }

    #[test]
    fn deduplicates_urls_in_canonical_and_lossless_modes() {
        let list = [
            "https://Example.com",
            "https://example.com:443/#top",
            "https://example.com/other?id=D000031992&utm_source=x&page=2",
            "https://example.com/?utm_source=x&srsltid=y",
            "http://example.com:8080/other?id=D000031992&page=2",
        ];
        assert_eq!(
            dedup_urls(&list, DedupOpts::default()).unwrap(),
            vec![
                "https://example.com/",
                "https://example.com/other?id=D000031992&page=2",
                "http://example.com:8080/other?id=D000031992&page=2",
            ]
        );

        let frag_list = [
            "https://Example.com/#top",
            "https://example.com/#top",
            "https://example.com/#bottom",
            "https://example.com:443/#top",
        ];
        let lossless = DedupOpts {
            canonicalize: false,
            drop_invalid: false,
        };
        assert_eq!(
            dedup_urls(&frag_list, lossless).unwrap(),
            vec![
                "https://example.com/#top",
                "https://example.com/#bottom",
                "https://example.com:443/#top",
            ]
        );

        let mixed = ["https://example.com", "http://[::1", "https://EXAMPLE.com/"];
        let err = dedup_urls(&mixed, DedupOpts::default()).unwrap_err();
        assert!(err.message().starts_with("invalid URL at index 2: "));

        let drop_bad = DedupOpts {
            canonicalize: true,
            drop_invalid: true,
        };
        assert_eq!(
            dedup_urls(&mixed, drop_bad).unwrap(),
            vec!["https://example.com/"]
        );
    }
}
