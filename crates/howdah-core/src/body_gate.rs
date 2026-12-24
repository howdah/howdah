//! Body gate (`[body_gate]`): which request paths may send a multipart body,
//! and what observe mode may propose for the list.

/// Longest path observe mode proposes.
const MAX_PROPOSED: usize = 255;

/// The path part of a request URI (before `?`), or `None` if it is not plain:
/// percent-encoding, a backslash, `//`, a `.` or `..` segment, not UTF-8, or
/// not starting with `/`. Howdah cannot see how the web server normalised such
/// a path, so it matches no entry. A trailing slash is fine, unlike in
/// `exceptions::uri_is_plain`.
pub fn request_path(uri: &[u8]) -> Option<&str> {
    let path = std::str::from_utf8(uri.split(|&b| b == b'?').next()?).ok()?;
    let rest = path.strip_prefix('/')?;
    if rest.contains(['%', '\\']) || rest.starts_with('/') || rest.contains("//") {
        return None;
    }
    if rest.split('/').any(|seg| seg == "." || seg == "..") {
        return None;
    }
    Some(path)
}

/// The observe-mode reason line for `path`, with all-digit segments turned into
/// `*`. `None` for a path that is not plain, is too long, or holds a byte that
/// is not safe to paste into the config (a `*` would widen the entry).
pub fn proposal(path: &str) -> Option<String> {
    if path.len() > MAX_PROPOSED
        || !path.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.~/-".contains(&b))
        || request_path(path.as_bytes()).is_none()
    {
        return None;
    }
    let entry: Vec<&str> = path
        .split('/')
        .map(|s| if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) { "*" } else { s })
        .collect();
    Some(format!("proposed: [body_gate] multipart_paths = ['{}']", entry.join("/")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_paths() {
        for ok in ["/", "/upload", "/upload/", "/a/b.php", "/a/..hidden"] {
            assert_eq!(request_path(ok.as_bytes()), Some(ok), "{ok}");
        }
        assert_eq!(request_path(b"/upload?x=/../y"), Some("/upload"));
        for bad in ["", "upload", "/a//b", "/a/../b", "/a/.", "/a%2fb", "/a\\b", "//", "http://h/upload"] {
            assert_eq!(request_path(bad.as_bytes()), None, "{bad}");
        }
        assert_eq!(request_path(b"/caf\xe9"), None);
    }

    #[test]
    fn proposals() {
        let p = |s: &str| proposal(s);
        assert_eq!(p("/orders/123/files").as_deref(),
            Some("proposed: [body_gate] multipart_paths = ['/orders/*/files']"));
        assert_eq!(p("/v2/upload/").as_deref(), Some("proposed: [body_gate] multipart_paths = ['/v2/upload/']"));
        assert_eq!(p("/a'b"), None);
        assert_eq!(p("/a*b"), None);
        assert_eq!(p(&format!("/{}", "a".repeat(255))), None);
        assert!(p(&format!("/{}", "a".repeat(254))).is_some());
        // A path the gate would refuse to match is never proposed.
        assert_eq!(p("/a/../b"), None);
    }
}
