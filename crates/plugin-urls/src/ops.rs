//! RFC 3986 validation, public-web checks, syntax-based normalization,
//! canonicalization, deduplication, and relative-reference resolution backed
//! by `fluent-uri`.

use std::collections::HashSet;
use std::net::Ipv4Addr;

use fluent_uri::component::{Host, Scheme};
use fluent_uri::normalize::Normalizer;
use fluent_uri::{Uri, UriRef};

use crate::model::UrlError;

/// Maximum character count admitted by [`is_public_web_url`].
const MAX_PUBLIC_URL_CHARS: usize = 2048;

/// Maximum length in bytes of a DNS domain name without a trailing root dot.
const MAX_DNS_DOMAIN_BYTES: usize = 253;

/// Maximum length in bytes of a single DNS label.
const MAX_DNS_LABEL_BYTES: usize = 63;

/// Reserved, internal, and special-purpose top-level domains rejected by
/// [`is_public_web_url`].
const RESERVED_TLDS: &[&str] = &[
    "localhost",
    "local",
    "internal",
    "intranet",
    "lan",
    "corp",
    "home",
    "localdomain",
    "onion",
    "invalid",
    "test",
    "example",
    "arpa",
];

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
    /// Skip invalid or disallowed URLs (`true`) instead of returning an error
    /// (`false`).
    pub(crate) drop_invalid: bool,
    /// Require every URL to pass [`is_public_web_url`] (`true`) instead of
    /// admitting any valid RFC 3986 URI-reference (`false`).
    pub(crate) public_only: bool,
}

impl Default for DedupOpts {
    fn default() -> Self {
        Self {
            canonicalize: true,
            drop_invalid: false,
            public_only: false,
        }
    }
}

/// Internal failure classification for [`check_public_web_url`].
enum PublicUrlError {
    /// RFC 3986 syntax parse error.
    Invalid(UrlError),
    /// Syntactically valid URI-reference rejected by public-web policy.
    NonPublic(&'static str),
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

/// Validates that `input` is a syntactically valid public `http` or `https`
/// web URL without performing DNS or network I/O.
///
/// # Errors
/// Returns [`UrlError`] with a concise reason when `input` exceeds
/// [`MAX_PUBLIC_URL_CHARS`], fails RFC 3986 parsing, uses a scheme other than
/// `http` or `https`, embeds userinfo credentials, specifies a port other than
/// `80` or `443`, uses an IP-literal host (including octal, hexadecimal,
/// decimal, or shorthand IPv4 forms), or names a single-label, malformed, or
/// reserved/internal DNS domain.
pub(crate) fn is_public_web_url(input: &str) -> Result<(), UrlError> {
    check_public_web_url(input).map_err(|err| match err {
        PublicUrlError::Invalid(parse_err) => parse_err,
        PublicUrlError::NonPublic(reason) => UrlError::new(reason),
    })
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
/// 1-based index of the first invalid or (when `opts.public_only` is `true`)
/// non-public URL.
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
        let text = raw.as_ref();
        if opts.public_only
            && let Err(err) = check_public_web_url(text)
        {
            if opts.drop_invalid {
                continue;
            }
            let idx = zero_idx + 1;
            return Err(match err {
                PublicUrlError::Invalid(parse_err) => UrlError::new(format!(
                    "invalid URL at index {idx}: {}",
                    parse_err.message()
                )),
                PublicUrlError::NonPublic(reason) => {
                    UrlError::new(format!("non-public URL at index {idx}: {reason}"))
                }
            });
        }

        match transform(text) {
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

/// Checks `input` against the public-web URL admission rules in deterministic
/// order, distinguishing RFC 3986 parse failures from policy rejections.
fn check_public_web_url(input: &str) -> Result<(), PublicUrlError> {
    if input.chars().nth(MAX_PUBLIC_URL_CHARS).is_some() {
        return Err(PublicUrlError::NonPublic("URL exceeds 2048 characters"));
    }

    let uri = UriRef::parse(input).map_err(|err| {
        PublicUrlError::Invalid(UrlError::new(format!(
            "invalid URL at byte {}: {err}",
            err.index()
        )))
    })?;

    let Some(scheme) = uri.scheme() else {
        return Err(PublicUrlError::NonPublic("scheme must be http or https"));
    };
    if !scheme.as_str().eq_ignore_ascii_case("http")
        && !scheme.as_str().eq_ignore_ascii_case("https")
    {
        return Err(PublicUrlError::NonPublic("scheme must be http or https"));
    }

    let Some(auth) = uri.authority() else {
        return Err(PublicUrlError::NonPublic("URL must have a host"));
    };
    if auth.has_userinfo() {
        return Err(PublicUrlError::NonPublic(
            "URL must not contain userinfo credentials",
        ));
    }
    match auth.port_to_u16() {
        Ok(None | Some(80 | 443)) => {}
        Ok(Some(_)) | Err(_) => {
            return Err(PublicUrlError::NonPublic("port must be 80 or 443"));
        }
    }
    if auth.host().is_empty() {
        return Err(PublicUrlError::NonPublic("URL must have a host"));
    }
    if matches!(
        auth.host_parsed(),
        Host::Ipv4 { .. } | Host::Ipv6 { .. } | Host::IpvFuture { .. }
    ) || auth.host().starts_with('[')
    {
        return Err(PublicUrlError::NonPublic(
            "IP-literal hosts are not allowed",
        ));
    }

    // Normalize unreserved percent-escapes and ASCII case on the URI before
    // inspecting host labels so encoded hostnames cannot bypass checks.
    let normalized = Normalizer::new()
        .default_port_with(|_| None)
        .normalize(&uri)
        .map_err(|err| {
            PublicUrlError::Invalid(UrlError::new(format!("cannot normalize URL: {err}")))
        })?;
    let Some(norm_auth) = normalized.authority() else {
        return Err(PublicUrlError::NonPublic("URL must have a host"));
    };
    let norm_host = match norm_auth.host_parsed() {
        Host::Ipv4 { .. } | Host::Ipv6 { .. } | Host::IpvFuture { .. } => {
            return Err(PublicUrlError::NonPublic(
                "IP-literal hosts are not allowed",
            ));
        }
        Host::RegName(name) => name.as_str(),
    };

    validate_public_domain(norm_host).map_err(PublicUrlError::NonPublic)
}

/// Validates an already unreserved-decoded, ASCII-lowercased `reg-name` as a
/// multi-label public DNS domain, rejecting IPv4 encodings and reserved TLDs.
fn validate_public_domain(norm_host: &str) -> Result<(), &'static str> {
    if norm_host.starts_with('[') || norm_host.parse::<Ipv4Addr>().is_ok() {
        return Err("IP-literal hosts are not allowed");
    }

    let domain = norm_host.strip_suffix('.').unwrap_or(norm_host);
    if domain.is_empty() || domain.len() > MAX_DNS_DOMAIN_BYTES {
        return Err("host is not a valid DNS domain");
    }
    if domain.parse::<Ipv4Addr>().is_ok() {
        return Err("IP-literal hosts are not allowed");
    }

    let mut label_count = 0_usize;
    let mut prev_label = "";
    let mut final_label = "";
    for label in domain.split('.') {
        if !is_valid_dns_label(label) {
            return Err("host is not a valid DNS domain");
        }
        prev_label = final_label;
        final_label = label;
        label_count += 1;
    }

    if is_ipv4_final_label(final_label) {
        return Err("IP-literal hosts are not allowed");
    }
    if label_count < 2 {
        return Err("host must be a multi-label public domain");
    }
    if is_reserved_tld(prev_label, final_label) {
        return Err("reserved or internal domain is not allowed");
    }

    Ok(())
}

/// Returns `true` when `label` is a valid lowercase ASCII LDH DNS label
/// (`1..=63` bytes of `[a-z0-9-]`, neither starting nor ending with `'-'`).
fn is_valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_DNS_LABEL_BYTES
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Returns `true` when a DNS final label triggers WHATWG IPv4 parsing (all
/// ASCII digits for decimal/octal/shorthand IPv4, or `0x`/`0X` plus hex digits).
fn is_ipv4_final_label(label: &str) -> bool {
    if label.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some(hex) = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
    {
        return hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

/// Returns `true` when the domain ends in a reserved or internal TLD (or
/// `.home.arpa`).
fn is_reserved_tld(prev_label: &str, final_label: &str) -> bool {
    (prev_label.eq_ignore_ascii_case("home") && final_label.eq_ignore_ascii_case("arpa"))
        || RESERVED_TLDS
            .iter()
            .any(|tld| final_label.eq_ignore_ascii_case(tld))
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
        DedupOpts, canonicalize_url, dedup_urls, is_public_web_url, normalize_url, resolve_url,
        validate_url,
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
            public_only: false,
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
            public_only: false,
        };
        assert_eq!(
            dedup_urls(&mixed, drop_bad).unwrap(),
            vec!["https://example.com/"]
        );
    }

    #[test]
    fn accepts_valid_public_web_urls_and_enforces_length_scheme_auth_and_port() {
        let valid = [
            "https://www.sec.gov/Archives/edgar/data/320193/000032019323000106/aapl-20230930.htm",
            "https://en.wikipedia.org/wiki/Bloomberg_L.P.",
            "http://example-site.co.uk:80/path",
            "https://sub.domain.org:443/a?b=1#c",
            "HTTPS://WWW.SEC.GOV.:443/Archives/",
            "https://example.com:/",
            "https://www.163.com/news",
            "https://xn--mnchen-3ya.de/info",
        ];
        for url in valid {
            assert_eq!(is_public_web_url(url), Ok(()), "expected {url:?} to pass");
        }

        let base = "https://www.sec.gov/";
        let at_limit = format!("{base}{}", "a".repeat(2048 - base.len()));
        assert_eq!(is_public_web_url(&at_limit), Ok(()));
        let over_limit = format!("{at_limit}a");
        assert_eq!(
            is_public_web_url(&over_limit).unwrap_err().message(),
            "URL exceeds 2048 characters"
        );

        assert!(
            is_public_web_url("http://[::1")
                .unwrap_err()
                .message()
                .starts_with("invalid URL at byte ")
        );
        for bad_scheme in [
            "ftp://www.sec.gov/file.txt",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "/relative/path",
            "//www.sec.gov/path",
        ] {
            assert_eq!(
                is_public_web_url(bad_scheme).unwrap_err().message(),
                "scheme must be http or https",
                "for {bad_scheme:?}"
            );
        }

        assert_eq!(
            is_public_web_url("https://admin:secret@bloomberg.com/")
                .unwrap_err()
                .message(),
            "URL must not contain userinfo credentials"
        );
        assert_eq!(
            is_public_web_url("https://@bloomberg.com/")
                .unwrap_err()
                .message(),
            "URL must not contain userinfo credentials"
        );
        for bad_port in [
            "https://bloomberg.com:8080/",
            "https://bloomberg.com:22/",
            "https://bloomberg.com:0/",
            "https://bloomberg.com:70000/",
        ] {
            assert_eq!(
                is_public_web_url(bad_port).unwrap_err().message(),
                "port must be 80 or 443",
                "for {bad_port:?}"
            );
        }
        assert_eq!(
            is_public_web_url("https:///etc/passwd")
                .unwrap_err()
                .message(),
            "URL must have a host"
        );
    }

    #[test]
    fn rejects_ip_literals_percent_bypasses_and_reserved_or_malformed_domains() {
        for ip_url in [
            "http://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1/",
            "https://127.0.0.1./",
            "https://1.1.1.1/",
            "https://[::1]/",
            "https://[::ffff:127.0.0.1]/",
            "https://[v1.fe80::a]/",
            "https://0177.0.0.1/",
            "https://017700000001/",
            "https://0x7f000001/",
            "https://127.0.0.0x1/",
            "https://0x7f.1/",
            "https://127.0.0.0x/",
            "https://2130706433/",
            "https://127.1/",
            "https://127.0.0.%31/",
            "https://%30%78%37%66%30%30%30%30%30%31/",
        ] {
            assert_eq!(
                is_public_web_url(ip_url).unwrap_err().message(),
                "IP-literal hosts are not allowed",
                "for {ip_url:?}"
            );
        }

        for single_label in [
            "https://localhost/",
            "https://%6c%6f%63%61%6c%68%6f%73%74/",
            "https://intranet/",
            "https://metadata/",
            "https://localhost./",
        ] {
            assert_eq!(
                is_public_web_url(single_label).unwrap_err().message(),
                "host must be a multi-label public domain",
                "for {single_label:?}"
            );
        }

        for reserved in [
            "https://app.localhost/",
            "https://printer.local/",
            "https://foo.%6c%6f%63%61%6c/",
            "https://metadata.internal/",
            "https://metadata.google.internal/",
            "https://portal.intranet/",
            "https://nas.lan/",
            "https://sso.corp/",
            "https://hub.home/",
            "https://box.localdomain/",
            "https://hidden.onion/",
            "https://nothing.invalid/",
            "https://unit.test/",
            "https://doc.example/",
            "https://router.home.arpa/",
            "https://10.0.0.1.in-addr.arpa/",
            "https://1.0.0.0.ip6.arpa/",
        ] {
            assert_eq!(
                is_public_web_url(reserved).unwrap_err().message(),
                "reserved or internal domain is not allowed",
                "for {reserved:?}"
            );
        }

        let long_label = format!("https://{}.com/", "a".repeat(64));
        let long_domain = format!(
            "https://{}.{}.{}.{}.com/",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(60)
        );
        for bad_dns in [
            "https://./",
            "https://example..com/",
            "https://example.com../",
            "https://.example.com/",
            "https://-bad.com/",
            "https://bad-.com/",
            "https://bad_host.com/",
            "https://bad%20host.com/",
            "https://bad%00host.com/",
            long_label.as_str(),
            long_domain.as_str(),
        ] {
            assert_eq!(
                is_public_web_url(bad_dns).unwrap_err().message(),
                "host is not a valid DNS domain",
                "for {bad_dns:?}"
            );
        }
    }

    #[test]
    fn dedup_public_only_filters_or_reports_non_public_and_invalid_urls() {
        let mixed = [
            "https://www.sec.gov/Archives/edgar?utm_source=x#top",
            "https://WWW.SEC.GOV:443/Archives/edgar",
            "http://169.254.169.254/latest/meta-data/",
            "https://%6c%6f%63%61%6c%68%6f%73%74/admin",
            "https://metadata.internal/token",
            "https://0x7f000001/",
            "https://en.wikipedia.org/wiki/Bloomberg_L.P.#History",
            "https://admin:secret@bloomberg.com/",
            "https://bloomberg.com:8080/",
            "ftp://files.sec.gov/archive.zip",
            "http://[::1",
        ];

        let filtered = dedup_urls(
            &mixed,
            DedupOpts {
                canonicalize: true,
                drop_invalid: true,
                public_only: true,
            },
        )
        .unwrap();
        assert_eq!(
            filtered,
            vec![
                "https://www.sec.gov/Archives/edgar",
                "https://en.wikipedia.org/wiki/Bloomberg_L.P.",
            ]
        );
        for url in &filtered {
            assert_eq!(is_public_web_url(url), Ok(()));
        }

        let strict_opts = DedupOpts {
            canonicalize: true,
            drop_invalid: false,
            public_only: true,
        };
        let err = dedup_urls(&mixed, strict_opts).unwrap_err();
        assert_eq!(
            err.message(),
            "non-public URL at index 3: IP-literal hosts are not allowed"
        );

        let syntax_err =
            dedup_urls(&["https://www.sec.gov/", "http://[::1"], strict_opts).unwrap_err();
        assert!(
            syntax_err
                .message()
                .starts_with("invalid URL at index 2: invalid URL at byte ")
        );
    }
}
