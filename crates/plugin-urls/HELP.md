# urls

The `runvil/urls` pack installs a native Lua prelude that provides the global `urls` table for RFC 3986 URL parsing, serialization, validation, public-web filtering, normalization, canonicalization, deduplication, and relative-reference resolution. Declare the pack in a prompt with `uses: [urls]`. The pack delivers all of its functionality through this Lua prelude.

```yaml
uses: [urls]
```

```lua
local ok, err = urls.is_public_web("https://www.sec.gov/Archives/edgar?utm_source=feed#top")
if ok then
    local clean = urls.canonical("https://www.sec.gov/Archives/edgar?utm_source=feed#top")
end
```

## Error handling

The prelude separates caller bugs from untrusted URL inputs:

- **Raised Lua errors**: Wrong argument types, missing required arguments, non-string table keys, unknown table fields or options, sparse or non-sequential arrays, out-of-range ports, and non-UTF-8 strings raise a Lua error. `urls.serialize` also raises a Lua error for structural URL errors such as a port without a host or an invalid IP literal.
- **Returned error values**: Invalid URL syntax, policy rejections, and resolution failures return a Lua error value instead of raising, so scripts can inspect untrusted URLs without `pcall`. `urls.validate` and `urls.is_public_web` return `false, err`; `urls.parse`, `urls.normalize`, `urls.canonical`, `urls.dedup`, and `urls.resolve` return `nil, err`.

## Functions

### `urls.parse(input)`

Parses an RFC 3986 URI or relative reference `input` (`string`) into a plain Lua table, or returns `nil, err` on failure.

Returns `nil, err` when `input` fails RFC 3986 syntax parsing (`"invalid URL at byte N: ..."`), has a port outside 0 to 65535 (`"port must be an integer in 0..=65535"`), or contains percent-encoded bytes that do not decode to valid UTF-8.

```lua
local parts, err = urls.parse("HTTPS://alice%20a:p%3Ass@ExAmPlE.com:8443/a/b%2Fc?k+1=v%2B1&flag#sec%201")
if parts then
    local scheme = parts.scheme
    local host = parts.host
    local seg1 = parts.segments[1]
    local seg2 = parts.segments[2]
    local first_param = parts.params[1]
end
```

#### Table shape

Optional fields are omitted (`nil`) when absent from the input. `path_absolute` and `segments` are always present.

- `scheme` (`string`, optional): ASCII-lowercased scheme. Omitted for relative references.
- `username` (`string`, optional): Percent-decoded userinfo before the first `:`.
- `password` (`string`, optional): Percent-decoded userinfo after the first `:`. Additional `:` characters stay intact inside `password`.
- `host` (`string`, optional): Percent-decoded `reg-name`, IPv4 address, or bracketed IPv6 or IPvFuture literal preserved with brackets (for example `"[2001:db8::1]"` or `"[v1.fe80::a]"`). Preserves original host letter case; an empty authority such as `http:///` yields `host = ""`.
- `port` (`integer`, optional): Port number from 0 to 65535. An empty port such as `https://example.com:/` omits `port`.
- `path_absolute` (`boolean`): `true` when the encoded path starts with `/`, `false` otherwise.
- `segments` (list of `string`): Percent-decoded path segments using Boost.URL's 1:1 leading-shield mapping. Empty path `""` yields `path_absolute = false` and `segments = {}`; root path `"/"` yields `path_absolute = true` and `segments = {}`. For any other path, one leading `"/./"`, `"./"`, or `"/"` is stripped before splitting on `/` and percent-decoding each segment (`%2F` decodes to `/` inside a single segment). Examples: `"./"` -> `{ "" }` (`path_absolute = false`), `"/./"` -> `{ "" }` (`path_absolute = true`), `"."` -> `{ "." }`, `"/a/b/"` -> `{ "a", "b", "" }`, `"/fast//query"` -> `{ "fast", "", "query" }`, `"http://h//"` -> `{ "", "" }`.
- `params` (list of `{ key = string, value = string? }`, optional): Present when `?` appeared in the input; omitted when `?` was absent. Splits on `&` and then on the first `=`, decoding `+` as space (`space_as_plus`) and `%2B` as `+`. A parameter without `=` (such as `?flag`) omits `value`; a parameter with an empty value (`?flag=`) sets `value = ""`. Bare `"?"` parses to `{ { key = "" } }`, `"?&"` parses to `{ { key = "" }, { key = "" } }`, and `"?a=b=c"` parses to `{ { key = "a", value = "b=c" } }`.
- `fragment` (`string`, optional): Percent-decoded fragment when `#` appeared (empty string `""` for bare `#`); omitted when `#` was absent.

### `urls.serialize(tbl)`

Serializes a plain URL parts table `tbl` (`table`) into a valid RFC 3986 URI or relative reference `string` with uppercase hex percent-encoding. Raises a Lua error on invalid field types, unknown keys, non-string keys, sparse sequences, or invalid URL structure.

Accepted keys are the nine fields from `urls.parse`: `scheme`, `username`, `password`, `host`, `port`, `path_absolute`, `segments`, `params`, and `fragment`.

```lua
local out = urls.serialize({
    scheme = "https",
    host = "example.com",
    port = 8443,
    segments = { "v1", "items/all" },
    params = {
        { key = "q", value = "hello world" },
        { key = "active" },
    },
    fragment = "top",
})
```

#### Serialization rules and edge cases

- `scheme`: Validated as an RFC 3986 scheme and ASCII-lowercased.
- `username`, `password`, `port`: Any of these requires `host` to be present. `:` in `username` is encoded as `%3A`; `:` in `password` stays unencoded. Setting `password` without `username` serializes `:password@`. `port` must be an integer from 0 to 65535.
- `host`: A value starting with `[` is validated as an RFC 3986 IPv6 or IPvFuture literal with no embedded userinfo, port, path, query, or fragment. All other host values are percent-encoded as an RFC 3986 `reg-name`.
- `segments`: Optional contiguous 1-based array of strings (no holes, no non-integer keys). `/` inside any segment is percent-encoded as `%2F`.
- `path_absolute`: Optional boolean. When omitted, defaults to `true` if `host` is set and `segments` is non-empty, and `false` otherwise. Explicitly passing `path_absolute = false` with both `host` and non-empty `segments` raises an error.
- Automatic path shielding and colon disambiguation: Empty `segments` serializes to `"/"` when `path_absolute` is `true` and `""` when `false`. A leading shield `"/./"` (absolute) or `"./"` (relative) is added automatically when `segments[1]` is `""`, or when `segments[1]` is `"."` and `#segments` is greater than 1. When no shield is needed and `scheme`, `host`, and `path_absolute` are all absent or `false`, `:` in `segments[1]` is encoded as `%3A` so the first segment cannot be misread as a scheme (for example `{ "a:b", "c:d" }` serializes to `"a%3Ab/c:d"`).
- `params`: Optional contiguous 1-based array of `{ key = string, value = string? }` tables (unknown entry keys or missing `key` raise an error). An empty `params = {}` omits `?`; pass `{ { key = "" } }` to emit a bare `"?"`. Spaces encode as `+`, while `+`, `&`, and `=` percent-encode as `%2B`, `%26`, and `%3D`.
- `fragment`: Percent-encoded with the RFC 3986 fragment charset; `""` emits a trailing `#`.

### `urls.validate(input)`

Validates `input` (`string`) as an RFC 3986 URI or relative reference. Returns `true` on success, or `false, err` (`"invalid URL at byte N: ..."`) on failure. Accepts absolute URIs, relative paths (such as `"/a/b?c=1"`), and scheme-relative references (`"//example.com/path"`).

```lua
local ok, err = urls.validate("/relative/path?x=1")
```

### `urls.is_public_web(input)`

Checks that `input` (`string`) is a syntactically valid public `http` or `https` web URL without performing DNS lookups or network I/O. Returns `true` on success, or `false, err` with a concise rejection reason.

```lua
local ok, reason = urls.is_public_web("http://169.254.169.254/latest/meta-data/")
```

#### Admission checks (in evaluation order)

1. **Length**: At most 2048 Unicode characters (`"URL exceeds 2048 characters"`).
2. **RFC 3986 syntax**: Must parse as a URI-reference (`"invalid URL at byte N: ..."`).
3. **Scheme**: Must be present and ASCII case-insensitively `http` or `https` (`"scheme must be http or https"`). Rejects relative references, scheme-relative URLs, `ftp`, `file`, and `javascript`.
4. **Authority and userinfo**: Must include an authority (`"URL must have a host"`) and no userinfo credentials, including an empty `@` such as `https://@example.com/` (`"URL must not contain userinfo credentials"`).
5. **Port**: Must be omitted, empty (`https://example.com:/`), 80, or 443 (`"port must be 80 or 443"`).
6. **Non-empty host**: Empty hosts such as `https:///etc/passwd` fail (`"URL must have a host"`).
7. **No IP literals**: Rejects IPv4, IPv6, and IPvFuture hosts. After unreserved percent-decoding and ASCII lowercasing, also rejects dotted IPv4 with a trailing dot (`127.0.0.1.`) and WHATWG octal, decimal, hexadecimal, or shorthand IPv4 forms (any final label of all ASCII digits or `0x`/`0X` plus hex digits, including percent-encoded bypasses such as `127.0.0.%31` or `%30%78...`) (`"IP-literal hosts are not allowed"`).
8. **DNS domain syntax**: After stripping an optional single trailing root dot, the domain must be 1 to 253 bytes and every `.`-separated label must be 1 to 63 bytes of lowercase ASCII letters, digits, or `-`, neither starting nor ending with `-` (`"host is not a valid DNS domain"`). Punycode labels such as `xn--mnchen-3ya.de` are accepted.
9. **Multi-label domain**: Must contain at least 2 DNS labels, rejecting single-label names such as `localhost`, `intranet`, or `metadata` even when percent-encoded (`"host must be a multi-label public domain"`).
10. **Public TLD**: Rejects reserved and internal TLDs (`localhost`, `local`, `internal`, `intranet`, `lan`, `corp`, `home`, `localdomain`, `onion`, `invalid`, `test`, `example`, `arpa`, including `home.arpa`, `in-addr.arpa`, and `ip6.arpa`) (`"reserved or internal domain is not allowed"`).

### `urls.normalize(input)`

Applies lossless RFC 3986 section 6.2.2 syntax-based normalization to `input` (`string`), returning the normalized `string` or `nil, err`.

- Lowercases scheme and host.
- Decodes percent-encoded unreserved characters (such as `%7e` -> `~`) and uppercases remaining hex escapes (`%2f` -> `%2F`).
- Resolves `.` and `..` path dot segments.
- Compresses IPv6 literals to canonical form (`[2001:0db8:0000:0000::0001]` -> `[2001:db8::1]`).
- Preserves explicit ports (including `:80` and `:443`), fragments, query parameters, and empty paths.

```lua
local norm, err = urls.normalize("HTTP://ExAmPlE.com:80/a/b/../c/%7euser/%2f")
```

### `urls.canonical(input)`

Canonicalizes an RFC 3986 URI or relative reference `input` (`string`) for comparison and deduplication, returning the canonical `string` or `nil, err`.

Applies these steps in order:

1. Strips any `#fragment`.
2. Applies RFC 3986 section 6.2.2 syntax-based normalization.
3. Strips default ports for `http` (port 80) and `https` (port 443). Cross-scheme ports (`http://example.com:443/x`, `https://example.com:80/x`) and ports on other schemes (`ftp://example.com:21`) remain intact.
4. Normalizes an empty authority path to `/` on `http` and `https` (for example `https://example.com` -> `https://example.com/`).
5. Strips empty `&` query segments and unambiguous tracking parameters matched ASCII case-insensitively after unreserved percent-decoding, omitting `?` when no parameters remain:
   - Any parameter with prefix `utm_` (such as `utm_source`, `utm_medium`, `utm_campaign`, `utm_term`).
   - Exact parameter names: `fbclid`, `gclid`, `srsltid`, `msclkid`, `yclid`, `igshid`, `igsh`, `gbraid`, `wbraid`, `twclid`, `ttclid`, `li_fat_id`, `_hsenc`, `_hsmi`, `mkt_tok`, `mc_cid`, `mc_eid`.
   - Non-tracking parameters keep their original order and spelling (near-misses like `utm` or `fbclid_2` and valueless flags like `flag` are kept).

Relative references keep their relative structure while normalizing syntax and stripping fragments and tracking parameters (for example `"?igshid=abc#top"` becomes `""`).

```lua
local canon, err = urls.canonical("HTTP://Example.com:80?utm_source=news&id=42&fbclid=1#sec")
```

### `urls.dedup(list [, opts])`

Deduplicates a contiguous 1-based Lua sequence of URL strings `list` in first-seen order, returning a new Lua array of unique transformed URL strings or `nil, err`.

`opts` is optional and accepts:

- `nil` or omitted: uses `{ canonicalize = true, drop_invalid = false, public_only = false }`.
- `boolean`: shorthand for `{ canonicalize = opts }`.
- `table` with any subset of these boolean fields (unknown keys raise a Lua error):
  - `canonicalize` (default `true`): `true` transforms each URL with `urls.canonical`; `false` transforms each URL with lossless `urls.normalize`.
  - `drop_invalid` (default `false`): `true` skips invalid URLs (and non-public URLs when `public_only = true`); `false` stops at the first failure and returns `nil, err`.
  - `public_only` (default `false`): `true` checks every entry with `urls.is_public_web` before transforming; `false` accepts any valid RFC 3986 URI-reference.

When `drop_invalid` is `false`, returned error messages include the 1-based index of the failing entry:

- Syntax failure: `"invalid URL at index N: ..."`
- Public-web rejection (`public_only = true`): `"non-public URL at index N: ..."`

```lua
local unique, err = urls.dedup({
    "https://WWW.SEC.GOV:443/Archives/edgar?utm_source=x#top",
    "https://www.sec.gov/Archives/edgar",
    "http://169.254.169.254/latest/meta-data/",
    "http://[::1",
}, {
    canonicalize = true,
    public_only = true,
    drop_invalid = true,
})
```

### `urls.resolve(base, ref)`

Resolves an RFC 3986 relative reference `ref` (`string`) against an absolute base URI `base` (`string`) per RFC 3986 section 5.2, stripping any fragment from `base` before resolving. Returns the resolved URI `string`, or `nil, err` on failure.

Returns `nil, err` when `base` is not a valid absolute URI (for example a relative path fails with `"invalid base URL at byte N: ..."`), `ref` is not a valid URI-reference (`"invalid reference URL at byte N: ..."`), or resolution cannot proceed such as against an opaque base URI like `mailto:user@example.com` (`"cannot resolve URL: ..."`).

```lua
local target, err = urls.resolve("https://example.com/docs/v1/guide.html#intro", "../v2/api.html?lang=en")
```
