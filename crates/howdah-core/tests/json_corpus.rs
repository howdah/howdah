//! False-positive gate for the JSON body source: the benign JSON request
//! bodies in `lab/integration/corpus/json` must write no Layer 2 event and no
//! `input_reaches_sink` event, at the shipped defaults, against an
//! application that reaches every correlated sink on every request with the
//! request only ever arriving as quoted data.

use std::ffi::{c_char, CStr};
use std::path::PathBuf;

use howdah_core::ffi::*;

fn corpus() -> Vec<(String, Vec<u8>)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../lab/integration/corpus/json");
    let mut out: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
        .expect("lab/integration/corpus/json")
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .map(|e| (e.file_name().to_string_lossy().into_owned(), std::fs::read(e.path()).unwrap()))
        .collect();
    out.sort();
    out
}

unsafe fn take(c: *mut howdah_ctx, f: unsafe extern "C" fn(*mut howdah_ctx) -> *mut c_char) -> Vec<String> {
    let mut v = Vec::new();
    loop {
        let p = f(c);
        if p.is_null() {
            return v;
        }
        v.push(CStr::from_ptr(p).to_string_lossy().into_owned());
        howdah_free_str(p);
    }
}

/// The first string value of a document, found the slow obvious way.
fn first_string(doc: &serde_json::Value) -> Option<String> {
    match doc {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Array(a) => a.iter().find_map(first_string),
        serde_json::Value::Object(o) => o.values().find_map(first_string),
        _ => None,
    }
}

#[test]
fn the_corpus_is_there_and_is_json() {
    let c = corpus();
    assert!(c.len() >= 4, "{} files", c.len());
    for (name, body) in c {
        serde_json::from_slice::<serde_json::Value>(&body).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn benign_json_bodies_write_no_event() {
    // The allowlist covers what the pretend application runs, as an operator
    // would set it, so any line left is a Layer 2 or a correlation event.
    let toml = "[sinks.command_exec]\nallow = [\"*\"]\n[sinks.eval]\nmode = \"off\"\n";
    for (name, body) in corpus() {
        for (ct, step) in [("application/json", 8192usize), ("application/json; charset=utf-8", 97), ("text/plain", 1)] {
            unsafe {
                let c = howdah_init(toml.as_ptr() as *const c_char, toml.len());
                howdah_request_begin(c, std::ptr::null(), 0, std::ptr::null());
                assert_eq!(howdah_body_begin(c, ct.as_ptr() as *const c_char, ct.len()), 1, "{name}");
                for chunk in body.chunks(step) {
                    assert_eq!(howdah_body_feed(c, chunk.as_ptr() as *const c_char, chunk.len()), HOWDAH_ALLOW, "{name} {ct}");
                }
                // The pretend application: the first string of the document
                // as a quoted shell argument and as a var_export'd literal, a
                // fixed command, a fixed include, a fixed outbound call and a
                // cache unserialize.
                let doc: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let first = first_string(&doc).unwrap_or_default();
                let quoted = format!("echo '{}' > /dev/null", first.replace('\'', "'\\''"));
                let code = format!("$n = '{}'; $len = strlen($n);", first.replace('\\', "\\\\").replace('\'', "\\'"));
                let calls: [(i32, &str, &[u8]); 5] = [
                    (HOWDAH_SINK_COMMAND_EXEC, "system", quoted.as_bytes()),
                    (HOWDAH_SINK_COMMAND_EXEC, "exec", b"echo FIXED_EXEC"),
                    (HOWDAH_SINK_EVAL, "eval", code.as_bytes()),
                    (HOWDAH_SINK_INCLUDE, "include", b"/srv/app/tpl/dashboard.php"),
                    (HOWDAH_SINK_UNSERIALIZE, "unserialize", b"a:2:{i:0;s:5:\"cache\";i:1;i:42;}"),
                ];
                for (id, fname, arg) in calls {
                    let a = howdah_sink_check(c, id, fname.as_ptr() as *const c_char, fname.len(), arg.as_ptr() as *const c_char, arg.len());
                    assert_eq!(a, HOWDAH_ALLOW, "{name} {ct} {fname}: {:?}", take(c, howdah_take_sink_log_line));
                }
                let url = b"https://api.example.test/v2/rates?base=EUR";
                assert_eq!(howdah_correlate_url_probe(c, url.as_ptr() as *const c_char, url.len(), 0), 0, "{name}");
                let sink_lines = take(c, howdah_take_sink_log_line);
                assert!(sink_lines.is_empty(), "{name} {ct}: {sink_lines:?}");
                howdah_request_end(c);
                let lines = take(c, howdah_take_log_line);
                assert!(lines.is_empty(), "{name} {ct} step {step}: {lines:?}");
                howdah_free(c);
            }
        }
    }
}
