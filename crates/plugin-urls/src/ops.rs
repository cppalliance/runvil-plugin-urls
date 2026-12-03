//! RFC 3986 validation, syntax-based normalization, and relative-reference
//! resolution backed by `fluent-uri`.

use fluent_uri::normalize::Normalizer;
use fluent_uri::{Uri, UriRef};

use crate::model::UrlError;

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

#[cfg(test)]
mod tests {
    use super::{normalize_url, resolve_url, validate_url};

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
}
