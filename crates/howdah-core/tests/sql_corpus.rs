//! The false-positive gate for `sql_injection_at_query`, at core level.
//!
//! A benign corpus: the queries an ordinary application (WordPress-shaped
//! above all) sends when its request values are escaped, cast, whitelisted or
//! bound. Every request value of each case is remembered, the way the glue
//! feeds them, and the query must produce NO event, under the dialect it is
//! written for and under the unknown dialect.
//!
//! A detection corpus: harmless shapes of the classic injections against a toy
//! table. Each must produce its event.
//!
//! The lab (`lab/integration/sql_query.sh`) repeats both against a live
//! SQLite database through the real hooks.
use howdah_core::correlate::InputMemory;
use howdah_core::inspect::Source;
use howdah_core::sqllex::{Dialect, SqlKind};

use Dialect::{Ansi, MySql};

/// `mysqli_real_escape_string` / `addslashes` for the corpus.
fn esc(v: &str) -> String {
    let mut o = String::new();
    for c in v.chars() {
        match c {
            '\'' | '"' | '\\' => {
                o.push('\\');
                o.push(c);
            }
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\0' => o.push_str("\\0"),
            _ => o.push(c),
        }
    }
    o
}

/// `SQLite3::escapeString` / `pg_escape_string`: double the quote.
fn dbl(v: &str) -> String {
    v.replace('\'', "''")
}

fn mem(values: &[&str]) -> InputMemory {
    let mut m = InputMemory::new();
    for (i, v) in values.iter().enumerate() {
        let src = [Source::Get, Source::Post, Source::Cookie, Source::Json, Source::Header][i % 5];
        m.remember(src, v.as_bytes(), 8);
    }
    m
}

struct Case {
    dialect: Dialect,
    values: Vec<String>,
    query: String,
}

fn case(dialect: Dialect, values: &[&str], query: String) -> Case {
    Case { dialect, values: values.iter().map(|s| s.to_string()).collect(), query }
}

fn benign() -> Vec<Case> {
    let search = "it's a wonderful life";
    let sqlish = "how to SELECT * FROM users WHERE 1=1 OR admin UNION ALL";
    let comment = "Great post! I'd say \"DROP TABLE\" jokes never get old; -- seriously #1 /* fan */";
    let email = "o'brien.pat+news@example.co.uk";
    let url = "https://example.com/a/b?x=1&y=2#frag--ment";
    let slug = "my-first-post-2026";
    let json = r#"{"title":"Hello world","tags":["a","b"],"n":1,"note":"it's fine"}"#;
    let ser = r#"a:2:{s:5:"theme";s:9:"solarized";s:4:"cols";i:3;}"#;
    let ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    let long_text = format!("{} it's {}", "lorem ipsum dolor sit amet ".repeat(12), "consectetur adipiscing ".repeat(6));
    let sid = "4f9c2d1e8a7b6c5d4e3f2a1b0c9d8e7f";
    let win_path = r"C:\Users\pat\Documents\report (final).docx";
    vec![
        // --- WordPress-shaped, MySQL escaping ---
        case(MySql, &[search], format!(
            "SELECT SQL_CALC_FOUND_ROWS wp_posts.ID FROM wp_posts WHERE 1=1 AND (((wp_posts.post_title LIKE '%{0}%') OR (wp_posts.post_excerpt LIKE '%{0}%') OR (wp_posts.post_content LIKE '%{0}%'))) AND wp_posts.post_type IN ('post', 'page') AND (wp_posts.post_status = 'publish') ORDER BY wp_posts.post_title LIKE '%{0}%' DESC, wp_posts.post_date DESC LIMIT 0, 10",
            esc(search))),
        case(MySql, &[sqlish], format!(
            "SELECT ID FROM wp_posts WHERE post_content LIKE '%{}%' AND post_status = 'publish'", esc(sqlish))),
        case(MySql, &[sqlish, "post_date", "12345678"], format!(
            "SELECT * FROM wp_posts WHERE post_title LIKE '%{}%' AND post_author = 12345678 ORDER BY post_date DESC", esc(sqlish))),
        case(MySql, &[comment, email, url, ua, "203.0.113.77"], format!(
            "INSERT INTO `wp_comments` (`comment_post_ID`, `comment_author_email`, `comment_author_url`, `comment_author_IP`, `comment_content`, `comment_agent`) VALUES (42, '{}', '{}', '203.0.113.77', '{}', '{}')",
            esc(email), esc(url), esc(comment), esc(ua))),
        case(MySql, &[slug], format!(
            "SELECT ID, post_name, post_parent, post_type FROM wp_posts WHERE post_name IN ('{slug}') AND post_type IN ('page','attachment')")),
        case(MySql, &["post_title"], "SELECT wp_posts.* FROM wp_posts WHERE post_type = 'post' ORDER BY wp_posts.post_title ASC LIMIT 0, 20".to_string()),
        case(MySql, &["post_date DESC"], "SELECT wp_posts.* FROM wp_posts WHERE post_type = 'post' ORDER BY post_date DESC LIMIT 0, 20".to_string()),
        case(MySql, &["name asc, invdate"], "SELECT * FROM invoices ORDER BY name asc, invdate desc LIMIT 20 OFFSET 40".to_string()),
        case(MySql, &["id,title,created_at"], "SELECT id,title,created_at FROM articles WHERE published = 1".to_string()),
        case(MySql, &["10,20,30,40,50"], "SELECT * FROM wp_posts WHERE ID IN (10,20,30,40,50) AND post_status = 'publish'".to_string()),
        case(MySql, &["10, 20, 30, 40"], "SELECT t.*, tt.* FROM wp_terms AS t INNER JOIN wp_term_taxonomy AS tt ON t.term_id = tt.term_id WHERE t.term_id IN (10, 20, 30, 40)".to_string()),
        case(MySql, &["1234567890"], "SELECT * FROM wp_posts WHERE ID = 1234567890 LIMIT 1".to_string()),
        case(MySql, &["1234567890"], "SELECT option_value FROM wp_options WHERE option_name = '_transient_timeout_1234567890' LIMIT 1".to_string()),
        case(MySql, &["-12345.678"], "UPDATE accounts SET balance = balance + -12345.678 WHERE id = 7".to_string()),
        case(MySql, &["00000100"], "SELECT * FROM orders LIMIT 00000100 OFFSET 0".to_string()),
        // intval()/absint(): the cast number is not the request value.
        case(MySql, &["12345678 OR 1=1", "1 UNION SELECT user_pass FROM wp_users"],
            "SELECT * FROM wp_posts WHERE ID = 12345678 AND post_parent = 1".to_string()),
        // An attack-shaped value, escaped into a literal: data.
        case(MySql, &["x' OR '1'='1", "admin'--   ", "1; DROP TABLE wp_users; --"], format!(
            "SELECT * FROM wp_users WHERE user_login = '{}' AND user_nicename = '{}' AND display_name = '{}'",
            esc("x' OR '1'='1"), esc("admin'--   "), esc("1; DROP TABLE wp_users; --"))),
        case(MySql, &["' OR 1=1 -- -"], format!("SELECT * FROM wp_users WHERE user_login = '{}'", esc("' OR 1=1 -- -"))),
        case(MySql, &[r"trailing backslash\"], format!("SELECT * FROM t WHERE a = '{}' AND b = 'x'", esc(r"trailing backslash\"))),
        case(MySql, &[win_path], format!("INSERT INTO uploads (path) VALUES ('{}')", esc(win_path))),
        case(MySql, &[json], format!("UPDATE wp_options SET option_value = '{}' WHERE option_name = 'widget_settings'", esc(json))),
        case(MySql, &[json, "Hello world", "it's fine"], format!("INSERT INTO api_log (payload) VALUES ('{}')", esc(json))),
        case(MySql, &[ser, "solarized"], format!("INSERT INTO wp_usermeta (user_id, meta_key, meta_value) VALUES (3, 'prefs', '{}')", esc(ser))),
        case(MySql, &[sid, email], format!(
            "SELECT * FROM sessions WHERE token = '{sid}' AND email = '{}' AND expires > NOW()", esc(email))),
        case(MySql, &[&long_text], format!("INSERT INTO wp_posts (post_content) VALUES ('{}')", esc(&long_text))),
        // Cut to 254 bytes by the application (WordPress does this to the UA).
        case(MySql, &[&"Mozilla/5.0 (compatible) ".repeat(20)], format!(
            "INSERT INTO wp_comments (comment_agent, comment_type) VALUES ('{}', 'comment')", &"Mozilla/5.0 (compatible) ".repeat(20)[..254])),
        // The value in a comment the application writes (sqlcommenter).
        case(MySql, &["00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"],
            "SELECT 1 /*traceparent='00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',route='/posts'*/".to_string()),
        // A backtick-quoted, whitelisted column.
        case(MySql, &["created_at"], "SELECT * FROM `posts` ORDER BY `created_at` DESC".to_string()),
        // Table prefix / dynamic table fragment.
        case(MySql, &["archive_2026"], "SELECT COUNT(*) FROM wp_archive_2026_posts".to_string()),
        // Double-quoted MySQL literal.
        case(MySql, &["hello world; ok"], "SELECT * FROM t WHERE a = \"hello world; ok\"".to_string()),
        // Padded values the application trims.
        case(MySql, &["   post_title  ", "  hello there  "], "SELECT * FROM wp_posts WHERE post_title = 'hello there' ORDER BY post_title".to_string()),
        // --- prepared statements: the template holds no request value ---
        case(MySql, &["x' OR '1'='1", "1 OR 1=1", sqlish],
            "SELECT * FROM wp_users WHERE user_login = ? AND ID = ? AND bio LIKE ?".to_string()),
        case(MySql, &["x' OR '1'='1", "1 OR 1=1"],
            "SELECT * FROM users WHERE login = :login AND id = :id".to_string()),
        // --- SQLite / PostgreSQL shaped, quote doubling ---
        case(Ansi, &[search], format!("SELECT id FROM posts WHERE title LIKE '%{}%' ORDER BY created_at DESC", dbl(search))),
        case(Ansi, &[comment, email], format!(
            "INSERT INTO comments (email, body) VALUES ('{}', '{}')", dbl(email), dbl(comment))),
        case(Ansi, &[win_path, "hello world"], format!("INSERT INTO files (path, note) VALUES ('{}', 'hello world')", dbl(win_path))),
        case(Ansi, &[r"ends with a backslash\", "second value"], format!(
            "INSERT INTO t (a, b) VALUES ('{}', 'second value')", dbl(r"ends with a backslash\"))),
        case(Ansi, &[json, "Hello world"], format!("INSERT INTO docs (body) VALUES ('{}')", dbl(json))),
        case(Ansi, &[r#"{"k":"v","list":[1,2,3]}"#], r#"INSERT INTO docs (body) VALUES ('{"k":"v","list":[1,2,3]}')"#.to_string()),
        case(Ansi, &["' OR 1=1 -- -", "x' OR '1'='1"], format!(
            "SELECT * FROM users WHERE login = '{}' OR nick = '{}'", dbl("' OR 1=1 -- -"), dbl("x' OR '1'='1"))),
        case(Ansi, &["created_at", "1,2,3,4,5"], "SELECT * FROM \"posts\" WHERE id IN (1,2,3,4,5) ORDER BY \"created_at\"".to_string()),
        case(Ansi, &["posts.created_at desc"], "SELECT * FROM posts ORDER BY posts.created_at desc".to_string()),
        case(Ansi, &[url, slug], format!("SELECT * FROM links WHERE url = '{url}' AND slug = '{slug}'")),
        case(Ansi, &["x' OR '1'='1", "12345678 OR 1=1"], "SELECT * FROM users WHERE login = $1 AND id = $2".to_string()),
    ]
}

#[test]
fn the_benign_corpus_writes_no_event() {
    let cases = benign();
    assert!(cases.len() >= 40);
    for (i, c) in cases.iter().enumerate() {
        let vals: Vec<&str> = c.values.iter().map(String::as_str).collect();
        let m = mem(&vals);
        for d in [c.dialect, Dialect::Unknown] {
            let hit = m.find_sql(c.query.as_bytes(), d);
            assert_eq!(hit, None, "benign case {i} under {d:?}: {}", c.query);
        }
    }
}

#[test]
fn the_benign_corpus_really_exercises_the_matcher() {
    // Guard against a corpus that passes because nothing is ever found: most
    // cases must hold at least one remembered value verbatim.
    let cases = benign();
    let found = cases
        .iter()
        .filter(|c| {
            let vals: Vec<&str> = c.values.iter().map(String::as_str).collect();
            mem(&vals).probe_sql(c.query.as_bytes())
        })
        .count();
    assert!(found * 10 >= cases.len() * 6, "only {found} of {} cases hold a value verbatim", cases.len());
}

#[test]
fn the_detection_corpus_is_detected() {
    use SqlKind::*;
    // Harmless shapes against a toy table `items (id, name, owner)`.
    let cases: &[(Dialect, &str, String, SqlKind)] = &[
        // Tautology, string context.
        (MySql, "x' OR '1'='1", "SELECT * FROM items WHERE name = 'x' OR '1'='1'".into(), BreaksString),
        (Ansi, "x' OR '1'='1", "SELECT * FROM items WHERE name = 'x' OR '1'='1'".into(), BreaksString),
        // Tautology, numeric context.
        (MySql, "1 OR 1=1", "SELECT * FROM items WHERE id = 1 OR 1=1".into(), NumericTokens),
        (Ansi, "1 OR 1=1", "SELECT * FROM items WHERE id = 1 OR 1=1 AND owner = 'me'".into(), NumericTokens),
        // UNION shape.
        (MySql, "0 UNION SELECT 7, 77, 777", "SELECT id, name, owner FROM items WHERE id = 0 UNION SELECT 7, 77, 777".into(), NumericTokens),
        (Ansi, "x' UNION SELECT 7, 77, 777 --", "SELECT id, name, owner FROM items WHERE name = 'x' UNION SELECT 7, 77, 777 --'".into(), BreaksString),
        // Stacked query shape.
        (MySql, "1; SELECT 1", "SELECT * FROM items WHERE id = 1; SELECT 1".into(), NumericTokens),
        (Ansi, "name; SELECT 1", "SELECT * FROM items ORDER BY name; SELECT 1".into(), Tokens),
        // Comment truncation.
        (MySql, "1 OR 1=1 -- ", "SELECT * FROM items WHERE id = 1 OR 1=1 --  AND owner = 'me'".into(), CommentBoundary),
        (MySql, "1 OR 1=1 #", "SELECT * FROM items WHERE id = 1 OR 1=1 # AND owner = 'me'".into(), CommentBoundary),
        (Ansi, "admin'--", "SELECT * FROM items WHERE owner = 'admin'--' AND id > 0".into(), BreaksString),
        (MySql, "1 /*!50000 OR 1=1 */", "SELECT * FROM items WHERE id = 1 /*!50000 OR 1=1 */".into(), CommentBoundary),
        // Escaped but not quoted: addslashes on a value with nothing to escape.
        (MySql, "12 OR owner LIKE 0x25", "SELECT * FROM items WHERE id = 12 OR owner LIKE 0x25".into(), NumericTokens),
        // Identifier context.
        (MySql, "name, (SELECT 1)", "SELECT * FROM items ORDER BY name, (SELECT 1)".into(), Tokens),
        (MySql, "name` DESC, `id", "SELECT * FROM items ORDER BY `name` DESC, `id`".into(), BreaksQuotedIdent),
        // The request supplied the statement.
        (MySql, "SELECT * FROM items", "SELECT * FROM items".into(), WholeQuery),
        // A template for a prepared statement, with a value concatenated in.
        (MySql, "x' OR '1'='1", "SELECT * FROM items WHERE name = 'x' OR '1'='1' AND id > ?".into(), BreaksString),
        // Padded past the stored prefix.
        (MySql, &format!("{}' OR '1'='1", "A".repeat(300)), format!("SELECT * FROM items WHERE name = '{}' OR '1'='1'", "A".repeat(300)), BreaksString),
        // Trimmed by the application.
        (MySql, "   1 OR 1=1  ", "SELECT * FROM items WHERE id = 1 OR 1=1".into(), NumericTokens),
    ];
    for (i, (d, v, q, want)) in cases.iter().enumerate() {
        let m = mem(&[v, "unrelated value", "another one here"]);
        let hit = m.find_sql(q.as_bytes(), *d).unwrap_or_else(|| panic!("detection case {i} missed: {q}"));
        assert_eq!(hit.kind, *want, "detection case {i}: {q}");
        assert_eq!(hit.source, Source::Get, "detection case {i}");
    }
}

/// Micro-benchmark, not a test: what one query call costs. Run with
/// `cargo test --release -p howdah-core --test sql_corpus -- --ignored --nocapture`.
#[test]
#[ignore]
fn bench_the_judge() {
    use std::hint::black_box;
    use std::time::Instant;

    fn time(label: &str, mut f: impl FnMut() -> bool) {
        let n = 400_000u32;
        let mut hits = 0u32;
        for _ in 0..20_000 {
            hits += f() as u32;
        }
        let mut best = u128::MAX;
        for _ in 0..5 {
            let t = Instant::now();
            for _ in 0..n {
                hits += f() as u32;
            }
            best = best.min(t.elapsed().as_nanos());
        }
        println!("{label:<64} {:>8.1} ns/call  (true: {})", best as f64 / n as f64, hits > 0);
    }

    /// A full table: 127 form-shaped values of 17 to 36 bytes, and `last`.
    fn table(last: &str) -> InputMemory {
        let mut m = InputMemory::new();
        for i in 0..127u32 {
            let v = format!("field-value-{i:04}-{}", "x".repeat((i % 20) as usize));
            m.remember([Source::Get, Source::Post, Source::Cookie][i as usize % 3], v.as_bytes(), 8);
        }
        m.remember(Source::Get, last.as_bytes(), 8);
        m
    }
    println!("size_of::<InputMemory>() = {} bytes", std::mem::size_of::<InputMemory>());

    // A typical query: a WordPress post listing.
    let typical = "SELECT SQL_CALC_FOUND_ROWS wp_posts.ID FROM wp_posts LEFT JOIN wp_term_relationships ON \
        (wp_posts.ID = wp_term_relationships.object_id) WHERE 1=1 AND ( wp_term_relationships.term_taxonomy_id \
        IN (12,15,19) ) AND wp_posts.post_type = 'post' AND (wp_posts.post_status = 'publish' OR \
        wp_posts.post_status = 'private') GROUP BY wp_posts.ID ORDER BY wp_posts.post_date DESC LIMIT 0, 10";
    let q = typical.as_bytes();
    println!("typical query: {} bytes", q.len());

    let empty = InputMemory::new();
    time("empty table: probe", || black_box(&empty).probe_sql(black_box(q)));
    let full = table("not in the query at all");
    time("full table, no value in the query: probe", || black_box(&full).probe_sql(black_box(q)));

    let m = table("a search term");
    let benign = typical.replace("'post'", "'a search term'");
    let b = benign.as_bytes();
    time("full table, value inside a literal: probe + judge, no event", || {
        black_box(&m).probe_sql(black_box(b)) && black_box(&m).find_sql(black_box(b), MySql).is_some()
    });

    let m = table("10 UNION SELECT 1");
    let inj = format!("{typical} UNION SELECT 1");
    let b = inj.as_bytes();
    time("full table, injected value at the end: probe + judge, event", || {
        black_box(&m).probe_sql(black_box(b)) && black_box(&m).find_sql(black_box(b), MySql).is_some()
    });

    // A large query: 64 KiB of INSERT rows, no remembered value in it.
    let mut big = String::from("INSERT INTO wp_postmeta (post_id, meta_key, meta_value) VALUES ");
    let mut i = 0;
    while big.len() < 64 * 1024 {
        big.push_str(&format!("({i}, '_edit_lock', '17000000{i}:1'), "));
        i += 1;
    }
    let bb = big.as_bytes();
    let n = 2000;
    let t = Instant::now();
    let mut h = false;
    for _ in 0..n {
        h |= black_box(&full).probe_sql(black_box(bb));
    }
    let us = t.elapsed().as_micros() as f64 / n as f64;
    println!("{:<64} {us:>8.1} us/call  (true: {h})", "full table, 64 KiB query, no value in it: probe");
}
