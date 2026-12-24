//! Body gate (`[body_gate]`): which request paths may send a multipart body,
//! and what observe mode may propose for the list.

/// Longest path observe mode proposes.
const MAX_PROPOSED: usize = 255;

/// Whether a request path, or a `multipart_paths` entry, is plain: it starts
/// with `/` and holds no percent-encoding, backslash, `#`, control byte, `//`,
/// or `.` or `..` segment. A trailing slash is fine, unlike in
/// `exceptions::uri_is_plain`. `?` is not judged here: it ends a request's path
/// and is a wildcard in an entry.
pub(crate) fn is_plain(path: &str) -> bool {
    path.starts_with('/')
        && !path.bytes().any(|b| b.is_ascii_control() || b"%\\#".contains(&b))
        && !path.contains("//")
        && !path.split('/').any(|seg| seg == "." || seg == "..")
}

/// The path part of a request URI (before `?`), or `None` if it is not UTF-8 or
/// not [plain](is_plain). Howdah cannot see how the web server read such a path
/// (nginx ends it at `#` but leaves the rest in `REQUEST_URI`), so it matches
/// no entry.
pub fn request_path(uri: &[u8]) -> Option<&str> {
    let path = std::str::from_utf8(uri.split(|&b| b == b'?').next()?).ok()?;
    is_plain(path).then_some(path)
}

/// The observe-mode reason line for `path`, with all-digit segments turned into
/// `*`, except the first: `/*/upload` would also match `/admin.php/upload`
/// (path info after a script name). `None` for a path that is not plain, is too long, or holds a byte that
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
        .enumerate()
        // Item 0 is the empty text before the leading `/`, item 1 the first segment.
        .map(|(i, s)| if i > 1 && !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) { "*" } else { s })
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
        // nginx ends the path at `#` but keeps the whole text in REQUEST_URI.
        for bad in ["/admin.php#/upload", "/a#", "/a\nb", "/a\tb", "/a\0b", "/a\x1fb", "/a\x7fb"] {
            assert_eq!(request_path(bad.as_bytes()), None, "{bad:?}");
        }
        assert_eq!(request_path(b"/upload?x=#y"), Some("/upload"));
    }

    #[test]
    fn proposals() {
        let p = |s: &str| proposal(s);
        assert_eq!(p("/orders/123/files").as_deref(),
            Some("proposed: [body_gate] multipart_paths = ['/orders/*/files']"));
        assert_eq!(p("/v2/upload/").as_deref(), Some("proposed: [body_gate] multipart_paths = ['/v2/upload/']"));
        // A `*` first segment would also match `/admin.php/upload`.
        for (path, entry) in [
            ("/7", "/7"),
            ("/7/upload", "/7/upload"),
            ("/7/9/upload", "/7/*/upload"),
            ("/orders/123/files", "/orders/*/files"),
        ] {
            let want = format!("proposed: [body_gate] multipart_paths = ['{entry}']");
            assert_eq!(p(path), Some(want), "{path}");
        }
        assert_eq!(p("/a'b"), None);
        assert_eq!(p("/a*b"), None);
        assert_eq!(p(&format!("/{}", "a".repeat(255))), None);
        assert!(p(&format!("/{}", "a".repeat(254))).is_some());
        // A path the gate would refuse to match is never proposed.
        assert_eq!(p("/a/../b"), None);
    }
}
