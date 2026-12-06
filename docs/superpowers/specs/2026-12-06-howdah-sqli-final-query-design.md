# SQL injection judged at the final query (`sql_injection_at_query`)

Status: built on `feat/sqli-final-query` (on top of `feat/correlation-sources`).
Builds on `2026-12-05-howdah-input-sink-correlation-design.md` and
`2026-12-06-howdah-correlation-sources-design.md`: the same per-request table
of remembered request values, a new place to ask it a question. This note
describes only what is built.

## The idea

Layer 2's `sql_injection` rule matches patterns in request text. It cannot know
whether the text ever reaches a query, or what it does there, so it is both
noisy (a blog comment about `UNION SELECT`) and evadable (any spelling the
patterns do not list).

Howdah runs inside PHP. At the moment the application calls the database it can
see two things no network device sees together: the query text the application
is about to send, and the values this request carried. The rule:

> A remembered request value appears verbatim in the query text **and** the
> bytes it contributed are not confined to one string literal, one quoted
> identifier, one comment, one number, one bare word, or a plain list of those.

That is injection in the literal sense: request bytes became query structure.
The rule does not care what the injected SQL says, so there is no payload list
to keep current and nothing to spell around.

New rule id `sql_injection_at_query`, Layer 3, Standard severity. Catalog 52 to 53.

## 1. Hook points

Function-table handler swaps (the `sink_hook.c` / `legacy_hook.c` mechanism)
and class-method swaps (the `phar_hook.c` / `soap_hook.c` pattern), installed
at first RINIT (the database extensions are usually shared objects loaded after
Howdah), only when the rule is armed, and only for what exists. An extension
that is not loaded is skipped; nothing is logged or shown as an error. No
php.ini directive is added. Everything lives in `crates/howdah-sys/sql_hook.c`.

| Family | Hooked | Query argument | Dialect |
|---|---|---|---|
| mysqli (procedural) | `mysqli_query`, `mysqli_real_query`, `mysqli_multi_query`, `mysqli_prepare`, `mysqli_stmt_prepare`, `mysqli_execute_query` (8.2+) | 2 | MySQL |
| mysqli (methods) | `mysqli::query`, `::real_query`, `::multi_query`, `::prepare`, `::execute_query` (8.2+), `mysqli_stmt::prepare` | 1 | MySQL |
| PDO | `PDO::query`, `PDO::exec`, `PDO::prepare` (and the copies of them in the internal driver subclasses `Pdo\Mysql`, `Pdo\Sqlite`, ... on 8.4+) | 1 | from the driver name, read only when a value is in the query |
| mysql (PHP < 7.0) | `mysql_query`, `mysql_unbuffered_query`, `mysql_db_query` | 1, 1, 2 | MySQL |
| SQLite3 | `SQLite3::query`, `::exec`, `::prepare`, `::querySingle` | 1 | ANSI |
| pgsql | `pg_query`, `pg_query_params`, `pg_prepare` | last-but-N, see below | ANSI |

Notes.

- **Procedural and method forms are separate function-table entries** even
  where PHP maps both to one C function, so each gets its own trampoline with
  a fixed argument position. No runtime guess about `$this`.
- **pgsql's connection argument is optional**, so the position depends on the
  argument count: `pg_query` 1 or 2 arguments, query is the last;
  `pg_query_params` query is argument 1 of 2 or 2 of 3; `pg_prepare` query is
  the last of 2 or 3.
- **Inherited methods.** A user class that extends `PDO` or `mysqli` copies the
  parent's internal methods when it is linked, which happens after the swap, so
  it gets the trampoline. Internal subclasses are linked at module startup,
  before the swap, and hold a copy of the original handler: after swapping a
  method the installer walks the class table and swaps every internal class's
  copy that still points at the original (this is what makes `PDO::connect()`
  on 8.4+, which returns `Pdo\Sqlite`, guarded). User classes preloaded by
  `opcache.preload` are linked before the swap and are not walked (limit).
- **The argument is read the way PHP will read it**: a non-string (an integer,
  a `Stringable` query-builder object) is coerced once in the call frame by
  `howdah_arg.h`, so `__toString` runs once and the guard and the driver see
  the same bytes. NULL, arrays and `strict_types` callers are left to PHP.
- **Prepared statements.** The template passed to `prepare` is query text and
  is judged like any other query: a request value concatenated into it is
  injection. Bound parameters (`bind_param`, `bindValue`, `execute([...])`,
  `pg_query_params`' array, `mysqli_execute_query`'s array) are never query
  text; no hook reads them, so they can never be an event.
- **When the rule is off** nothing is swapped. When it is on and the request
  remembered nothing, the trampoline's cost is one callback that returns at
  once; the original handler is then called with the frame untouched.
- Compiles with `-Werror=incompatible-pointer-types` on every ABI generation
  (checked on 5.4, 5.6, 7.4, 8.3, 8.4, 8.6).

Not hooked: `PDOStatement::execute`, `mysqli_stmt::execute` (no query text),
`odbc_exec`, `sqlsrv_query`, `oci_parse`, `db2_exec`, `ibase_query`, and
database libraries that speak the wire protocol themselves in PHP.

## 2. The judgment

### The lexer (`crates/howdah-core/src/sqllex.rs`)

Hand written, no dependency, no allocation, one forward pass. Tokens:
whitespace, word (identifier or keyword), number, string (`'...'` or `"..."`),
quoted identifier (`` `...` ``), comment (`--`, `#`, `/* */`), punctuation
(every other byte is its own token). It never fails: unknown bytes are
punctuation, an unterminated literal or comment runs to the end of the text.

Two readings, chosen by the hook:

| | MySQL reading | ANSI reading (SQLite, PostgreSQL, everything else) |
|---|---|---|
| `\` in a `'...'`/`"..."` literal | escapes the next byte | an ordinary byte (except in a PostgreSQL `E'...'` literal) |
| `''` / `""` / ```` `` ```` inside the matching literal | an escaped quote | the same |
| `-- ` | a comment only when followed by whitespace, a control byte or the end | `--` is always a comment |
| `#` | a comment to end of line | punctuation |
| `/*! ... */` | **not** a comment: MySQL executes the body, so it is lexed as code | a comment |

Numbers take digits, letters, `_`, `.` and an exponent sign (`1e-5`), so
`192.168.1.10` and `1.5e-3` are one token each. Words are `[A-Za-z0-9_$]` and
every byte above 0x7F.

Not modelled: PostgreSQL dollar-quoted strings (`$$...$$`) and nested block
comments, SQL Server `[bracketed]` identifiers, Oracle `q'[...]'`. Text inside
those is lexed as code. See limits.

### What counts

Let the value's occurrence be the byte span `[s, e)` of the query. The lexer
gives the token that holds `s`.

1. **The span is the whole query** (ignoring surrounding whitespace and a final
   `;`): event, kind `is the whole query`. The request supplied the statement.
2. **`s` is inside a string literal** (after its opening quote):
   - the span ends before the literal's closing quote: **no event**. The value
     is data, whatever it says. This is the search box, the comment text with
     SQL words, the JSON blob, the `LIKE '%term%'` pattern.
   - otherwise the literal ended inside the value: event, kind
     `breaks out of a string literal`.
   - MySQL reading only: the span ends inside the literal but its last byte
     is a backslash that escapes the application's closing quote (the first
     half of the two-parameter trick): event, same kind. Correct escaping
     leaves a doubled backslash there, and the literal is re-read from its
     start to tell the two apart.
   - A value whose last byte is the **quote** is *not* an event. The first
     draft made it one ("the value's quote pairs with the application's
     closing quote"); the fuzz target showed that `'abc''` + the rest is
     also exactly what a correctly doubled `abc'` looks like at that span.
     The two cannot be told apart without guessing at the template, so the
     rule gives up the case (see "What verbatim-only misses").
3. **`s` is inside a quoted identifier**: the same, kind
   `breaks out of a quoted identifier`.
4. **`s` is inside a comment**: no event when the span ends inside it, otherwise
   event, kind `spans a comment boundary`.
5. **Otherwise `s` is in code.** The tokens the span touches are read (a token
   the span only partly covers counts whole: the value extended a token the
   application started). Whitespace is ignored. **No event** when they form a
   *plain list*:

   ```
   list  := item? ( "," item? )*
   item  := sign? number dir?  |  word ( "." word )* dir?
   sign  := "+" | "-"            dir := ASC | DESC   (any case)
   ```

   So one number, one bare word, one dotted name, `created_at DESC`,
   `1,2,3`, `id, title, created_at`, `-5`, `t.col ASC, 2 DESC` are not events.
   Anything else is: a comment that starts in the span is
   `spans a comment boundary`; otherwise `adds tokens in a numeric context`
   when the first token is a number or a sign, else
   `adds tokens outside a literal`.

A value that carries its own quotes (`'pending'` placed raw after `status =`)
is an event: it contributed a quote boundary.

### The cases, and why

| Case | Query (value in **bold**) | Verdict |
|---|---|---|
| Closes the literal it started in | `WHERE n = '`**`x' OR '1'='1`**`'` | event, breaks out of a string literal |
| Numeric context, adds tokens | `WHERE id = `**`1 OR 1=1`** | event, numeric context |
| Comment truncation | `WHERE id = `**`12345678 -- `**` AND active = 1` | event, comment boundary |
| Stacked | `ORDER BY `**`created_at; DROP TABLE t`** | event, outside a literal |
| UNION shape | `WHERE id = `**`1 UNION SELECT 1,2`** | event, numeric context |
| One identifier | `ORDER BY `**`created_at`** | no event |
| Ordering term | `ORDER BY `**`post_date DESC`** | no event |
| Integer list | `WHERE id IN (`**`1,2,3,4,5`**`)` | no event |
| Escaped search text | `LIKE '%`**`SELECT name FROM users`**`%'` | no event |
| Number | `LIMIT `**`100000000`** | no event |
| Value in a comment | `/* trace=`**`00-4bf92f35-01`**` */ SELECT ...` | no event |

**Identifier lists and ordering terms** are my addition to the owner's starting
position (which exempted one identifier and a list of numbers). Reason: request
chosen column lists and `col dir` ordering terms are common in real
applications (grid widgets send `name asc, invdate`; REST APIs take
`fields=id,title`), and the list grammar admits no operator, parenthesis,
keyword position, literal, comment or statement separator. It is the same
power a single identifier already has (pick a column), several times. This is
the first thing to overrule if the owner disagrees: one constant in `sqllex.rs`.

**Residual gap of the list exemption.** A request that controls an unquoted
position can supply more list items than the application meant: `LIMIT 0,
100000000` where it meant one number, a second function argument, another
column to select or sort by (`ORDER BY password_hash` leaks through ordering).
It cannot reach another table, add a condition or start a statement.

**Residual gap of the single-word exemption.** `WHERE id = $v` with the value
`id` (a column name) is a tautology made of one word token. It is
indistinguishable, at the token level, from `ORDER BY $v`. Not an event.

### Backslashes: which reading, and the ambiguity

`'it\'s', 'hello world'` is two literals to MySQL and broken SQL to SQLite.
Reading every query both ways and reporting either would fire on every MySQL
query that holds an escaped apostrophe next to another value, so the dialect
has to be known. It is: mysqli and mysql are MySQL, SQLite3 and pgsql are
ANSI, and for PDO the trampoline asks the object for `PDO::ATTR_DRIVER_NAME`
(`mysql` means MySQL, anything else ANSI). That call is made only after a
cheap probe found a remembered value in the query, so ordinary PDO queries pay
nothing for it; it is made on the internal `PDO::getAttribute` only (a user
override is not run), with errors suppressed.

When the driver cannot be read the dialect is *unknown*, and the rule reports
only what is an event under **both** readings (fewer events, never a
dialect-confusion false positive).

Two places stay ambiguous even with the dialect known, and there the rule takes
the reading that does **not** hide an injection:

- **MySQL with `NO_BACKSLASH_ESCAPES`** (a server `sql_mode` Howdah cannot
  see). A value that sits inside a literal under the MySQL reading but carries
  its *own* `\'` (the backslash is part of the value, not added by the
  application) would close the literal on such a server. That is an event,
  `breaks out of a string literal`. A correctly escaped value can never look
  like this: escaping turns the value's `\` into `\\`, so the escaped form is
  not the value verbatim. The exceptions are values that sit inside their own
  escaped form at an offset (`\'abc` inside `\\\'abc`, `\\'` inside
  `\\\\''`); in every such case the byte in front of the span is a
  backslash, so a span with a backslash in front of it is never judged by
  this rule. (Found by the fuzz target; the first draft only skipped the
  span's first byte.)
- **Only whole values get the two backslash rules.** A value longer than 128
  bytes is matched by its stored first 128 bytes; that cut can end anywhere,
  including on the application's escaping backslash, so it is judged by the
  token rules alone. The whole value, confirmed by the tail hash, is judged
  by every rule.
- **A span of nothing but quote characters inside one literal is never an
  event.** Eight quotes correctly doubled hold the eight-quote value again one
  byte early, on the application's opening quote; quotes alone add no token
  but a literal.
- **MySQL `/*! ... */`** is read as code, because MySQL runs it.

### What correct escaping looks like to this rule

- `mysqli_real_escape_string` / `addslashes` on a value with a quote or a
  backslash produce text that differs from the value: the value is **not found
  verbatim**, so there is no event. That is the correct outcome and needs no
  special case.
- The same functions on a value with no quote and no backslash return it
  unchanged. Inside a literal that is contained (no event). **Outside** a
  literal it is found and judged: `WHERE id = ` + escaped `1 OR 1=1` is an
  event. That is the classic "escaped but not quoted" bug, and it is real.
- `intval`, `(int)`, `%d`: the number is not the value; not found, no event.
- A bound parameter never appears in query text.

## 3. Matching

- **What is compared.** The table (`correlate.rs`, unchanged in size and
  policy) keeps the first 128 bytes of each value and its length. For this
  rule each entry additionally records, when it is stored:
  - where its *core* starts and ends: the value without leading and trailing
    whitespace (PHP `trim`'s set). The SQL match is on the core, so
    `trim($v)` in the application changes nothing, and neither does padding a
    value with spaces;
  - for a value longer than 128 bytes that Howdah held in full when it was
    remembered (GET, POST, cookie, header values up to 64 KiB; JSON strings up
    to 16 KiB), a keyed 64-bit hash of the bytes after the first 128.
  This adds 16 bytes per slot (about 2 KiB per worker) and, per stored value
  longer than 128 bytes, one hash pass over at most 64 KiB.
- **Search.** One pass over the first 64 KiB of the query
  (`CORR_MAX_SCAN_BYTES`, as for the other sinks) with the existing 4-byte gram
  filter. A query that holds no remembered value costs a load, a multiply and
  a bit test per byte. Nothing is lexed until a remembered value's stored bytes
  have been compared equal at some position.
- **Every occurrence is judged**, not only the first: a value can sit harmlessly
  in a literal and again, later, in code.
- **Values of at most 128 bytes** are compared in full; the judged span is
  exact.
- **Longer values.** The first 128 bytes are compared. If that prefix alone is
  an event, it is an event. Otherwise the span the whole value *would* cover
  is judged, and only if that would be an event the tail hash is checked: equal
  means the whole value is there verbatim and the event stands; different
  means the application changed the value (escaped it, cut it) and there is no
  event. Without the hash a 128-byte run of padding in front of the payload
  would hide it, and without the check a value the application truncated with
  `substr` inside a literal would look like a breakout.
  When no tail hash exists (the raw body, a JSON string over 16 KiB, a value
  over 64 KiB) only the first 128 bytes are judged.
- **Bounds.** Query scan 64 KiB. Stored-byte comparisons 256 KiB per call
  (existing budget). Tail hashing 256 KiB per call; when it runs out, longer
  values fall back to prefix-only for the rest of the call. Token walks
  outside a literal 1 MiB per call; when it runs out the call ends with no
  event (fail open). All linear, no recursion, no allocation.

### What verbatim-only misses

- A value the application transformed before the query, other than trimming:
  `strtolower`, `stripslashes`, `urldecode` a second time, `strip_tags`,
  `str_replace` filters, `base64_decode`, `json_decode` of a nested string,
  character-set conversion, `substr` that cuts into the payload. An attacker
  who knows the transformation can spell the payload so that only the
  transformed form is SQL.
- Values shorter than `[sinks.input_correlation] min_value_bytes` (default 8):
  `1 or 1` is six bytes. Lowering it to 4 widens coverage and coincidence both.
- A value assembled from several request values (`$a . $b`), each harmless
  alone: each is judged alone. (The two-parameter backslash trick is caught on
  its second half when that half is long enough to be remembered.)
- Second-order injection: a value stored by one request and concatenated by
  another.
- A value not in the table: more than 128 values in the request (sampled, 16
  guaranteed per source), multipart file contents, the URL path, anything read
  from a source Howdah does not feed.
- Query text past 64 KiB.
- A value that ends exactly on its own quote (`abc'`): see "What counts".
  It breaks the statement but carries no SQL of its own.

## 4. Rule identity and mode

- `RuleId::SqlInjectionAtQuery`, `sql_injection_at_query`, Layer 3, Standard.
- `[sinks.sql_query] mode = "off" | "detect" | "block"`, default `detect`. Like
  `[sinks.input_correlation]` it is its own: it does not inherit `sinks.mode`
  or the global `detect`/`block`, so upgrading never starts refusing queries.
  A global `off` or `[sinks] enabled = false` silences it.
- The table is filled when **either** `input_correlation` or `sql_query` is
  armed. Its shape (`min_value_bytes`, `headers`, `body`) is still configured
  under `[sinks.input_correlation]`, whichever rule uses it: one table, one
  place to configure it.
- `[[exceptions]]` are honoured (`rule = "sql_injection_at_query"`, usually
  with a `script` facet): the way to let a database console (Adminer,
  phpMyAdmin) send request-supplied SQL.
- **`block`.** The original handler is not called, so nothing reaches the
  database. What the caller sees:

  | Call | Blocked call returns |
  |---|---|
  | mysqli / mysql / pgsql functions and methods | `false`. No exception is thrown even under `MYSQLI_REPORT_STRICT`, and `mysqli_error()` / `errno` are not set: Howdah does not invent driver errors. |
  | `SQLite3::*` | `false` |
  | `PDO::*`, error mode `ERRMODE_EXCEPTION` (the default since 8.0) | throws `PDOException` with the message `Howdah: query refused (sql_injection_at_query)`, code `0`, `errorInfo` unset |
  | `PDO::*`, `ERRMODE_WARNING` | an `E_WARNING` with the same message, returns `false` |
  | `PDO::*`, `ERRMODE_SILENT`, or the mode could not be read | `false`; `errorCode()` / `errorInfo()` keep whatever the previous call left |

  The request is not ended by Howdah (the application decides what a failed
  query means), unlike the SOAP guard's 403.

## 5. What is logged

One line per refused or reported call, in the Layer 3 sink slot:

```
"rule":"sql_injection_at_query","layer":3,
"reason":"get value changes the structure of the query passed to PDO::query (breaks out of a string literal)"
```

Source, function name, match kind. **Never** the query, the value, the
parameter name, a table or column name, or an offset.

## 6. Cost

- Rule off: no hook installed.
- Request remembered nothing: one indirect call per query, returns immediately.
- Values remembered, none in the query: the gram-filter pass over the query.
- A value is in the query: its stored bytes are compared, then the lexer runs
  from where it last stopped (it only moves forward) to the occurrence.
- Measured (release build, one core of the development host, a 379-byte
  WordPress post-listing query, a full table of 128 values;
  `cargo test --release -p howdah-core --test sql_corpus -- --ignored
  --nocapture`): empty table 2 ns; full table and no value in the query
  0.19 us; a value inside a literal (found, lexed, no event) 1.1 us; an
  injected value (event) 1.6 us; a 64 KiB query with no value in it 33 us.
  The table is 22,256 bytes per worker (was about 20 KiB).

## 7. False-positive gate

`crates/howdah-core/tests/sql_corpus.rs` and `lab/integration/sql_query.sh`
hold a benign corpus (WordPress-shaped queries with escaped or cast request
values, LIKE search terms, numeric ids, `ORDER BY` columns, integer `IN`
lists, slugs, emails, URLs, escaped apostrophes, SQL words inside literals,
JSON blobs, prepared statements with bound parameters) that must produce zero
events, and a detection corpus of harmless shapes against a toy table.

Known sources of a false positive, by construction:

- **Request-supplied SQL by design**: database consoles, report builders that
  accept a `where` fragment. True by the rule's definition; use an exception.
- **Coincidence**: a request value that equals, byte for byte and at least 8
  bytes long, a multi-token stretch of the application's own query text (a
  visitor searching a site for `SELECT * FROM wp_posts` while the page runs a
  query that begins with exactly that). The value's escaped copy inside the
  literal is fine; the coincidental match on the application's own text is
  reported.
- **Unquoted values that are not SQL-safe anyway**: an unquoted date
  (`2026-12-05` is arithmetic to the database) is an event.
- **PostgreSQL dollar-quoted text** holding a request value is read as code.

## 8. Testing

- Unit tests in `sqllex.rs` and `correlate.rs`; `ffi.rs` tests for mode,
  exceptions, logging and independence from the other modes.
- `tests/sql_corpus.rs`: both corpora at core level, each benign query under
  the dialect it is written for.
- `fuzz/fuzz_targets/sql_judge.rs`: never panics; bounded work; the probe
  never misses what the check reports; and the property that a value placed
  inside a correctly escaped single-quoted literal is never an event, for
  three escapers (quote doubling read as ANSI; backslash escaping read as
  MySQL; quote and backslash doubling read as MySQL), each also under the
  unknown dialect. It found three false positives in the first draft, all
  fixed above. The property is asserted where every verbatim copy of the
  value lies inside the literal; a value that also spells part of the
  application's own text (`c = `), or the opening quote plus the start of
  its own escaped form, is the coincidence case of section 7 and is only
  checked for panics.
- `lab/integration/sql_query.sh`: live `pdo_sqlite` and `sqlite3` on every
  image that has them; mysqli argument extraction against an unconnected
  handle where the lab can build the extension (no MySQL server is run).
