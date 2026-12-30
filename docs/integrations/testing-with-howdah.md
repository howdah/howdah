# Use Howdah as a sensor while you test

In log mode Howdah tells you what your code did, not only what a visitor sent: this
file started a shell command, this query was changed by a request value. That is useful
before a release too. Two recipes:

- [A CI gate](#a-ci-gate-fail-the-build-when-new-code-does-something-new): your own tests
  run with Howdah loaded, and the build fails when new code does something it did not do
  before.
- [A web scanner with Howdah](#a-web-scanner-with-howdah): the scanner sends odd input,
  and Howdah tells you where it reached a query or a command.

Both use [`ci/howdah-ci.toml`](ci/howdah-ci.toml), which turns on `[sinks] observe` so
that Layer 3 lines have a `script` field. It is for tests, not for a live site.

`mode = "detect"` does not switch off everything. Rules that block by default, such as
includes from `php://` or `data:`, still block. If a test fails only with Howdah
loaded, look in the event lines first.

## A CI gate: fail the build when new code does something new

**Use it when** you review pull requests and want to see that a change starts to run
programs, call `eval`, or build a query from request text, also when that is easy to miss
in the diff (for example in an updated package).

**What it does.** `howdah-gate.sh` runs your test command with Howdah loaded, collects
the event lines, and reduces each one to a pair: the rule, and the script (or, without
a script, the request path). It never uses the `reason` text. A pair that is not in
the committed `baseline.tsv` fails the build.

| File | |
|---|---|
| [`ci/howdah-gate.sh`](ci/howdah-gate.sh) | runs the tests and the comparison |
| [`ci/howdah-gate.php`](ci/howdah-gate.php) | reads the events; called by the script |
| [`ci/howdah-ci.toml`](ci/howdah-ci.toml) | the Howdah config for tests |
| [`ci/github-actions.yml`](ci/github-actions.yml) | an example workflow |

**It finds surprises, not attackers.** It helps against mistakes and forgotten side effects.
Hostile code runs in the same job: it can empty the event file or start PHP without
Howdah, and a pull request can edit `baseline.tsv` or the script. So review changes to
`ci/howdah/` with care, for example with a `CODEOWNERS` entry, and do not use a green gate
as proof that a package is safe.

### Set it up

Copy the first three files to `ci/howdah/` in your repository. You need a PHP with
Howdah in it, for example the image `ghcr.io/howdah/howdah:1.11.0-php8.3`. Write the
first baseline, read it, and commit it:

```sh
ci/howdah/howdah-gate.sh --baseline ci/howdah/baseline.tsv --update -- php tests/run.php
```

In CI, run the same command without `--update`. Put your own test command after `--`.

This is a real run from the lab, with a tiny application. Its baseline:

```
# Howdah baseline: rule <tab> place. Written by howdah-gate.sh --update.
# Review every line that a change adds, as you review code.
command_exec	script:lib/thumb.php
command_exec	script:tests/run.php
```

Then somebody changes `lib/report.php` so that it starts a program. The page still
shows the right text, so the tests pass. The gate does not (exit code 1):

```
tests ok
NEW   command_exec  script:lib/report.php  (1 event(s), log)
howdah-gate: 3 event(s), 3 pair(s), 1 new
```

If the change is right, run `--update` and commit the new line with the code. The
reviewer then sees one added line that says `command_exec script:lib/report.php`.

### Good to know

- **No Howdah is an error, not a pass.** Before the tests, the script checks that Howdah
  is loaded, that it accepts the config, and that a test event reaches the log. If not,
  the exit code is 2.
- **It sees only what your tests run.** Code without a test gives no events.
- **A script that is already in the baseline for a rule may do more of the same.** A second
  shell command in `lib/thumb.php` is not new. Keep the scripts that may start programs
  few and small.
- Line numbers do not matter. Parts of a request path that are only digits become `*`.
- Layer 4 lines have no `script` field. The gate finds the file by its `script_sha256`.
- `[sinks.include]` is off in the test config. Its proposals come once per directory and
  worker, so the baseline would change with the order of the tests.
- A test tool that uses `eval` for mock objects gives `eval` pairs for its own files.
  They belong in the baseline. Not tested here with PHPUnit or Pest.
- Tests that start their own PHP server are covered, because the config is passed on in
  `PHP_INI_SCAN_DIR`. A server that you started before the script is not.
- The event file is kept as a build artifact in the example. It has request paths of your
  tests in it.
- The workflow file was checked with actionlint and its command was run in the same
  image. **Not tested:** the workflow on GitHub itself.

**Undo:** remove the CI step and `ci/howdah/`. Nothing else is changed.

## A web scanner with Howdah

**Only scan systems you own, or have written permission to scan.** Use a copy of your
application with throwaway data: a scanner submits forms and can delete things.

**Use it when** a scanner gives you a long list and you want to know what to fix first.
A scanner sees the application from outside and has to guess from the answers. Howdah
sees the call. Its events fall in two groups:

- **Somebody sent something odd.** Layer 1 and 2 lines, such as `sql_injection`. During a
  scan you get many. They say nothing about your code.
- **It arrived.** `sql_injection_at_query` means a request value changed the structure of a
  query. `input_reaches_sink` means a request value arrived in a command, in evaluated
  code or in an include. Each one names a place in your code to look at.

### Run it

[`ci/zap-plan.yaml`](ci/zap-plan.yaml) is a small plan for
[OWASP ZAP](https://www.zaproxy.org/): crawl the site, then send SQL injection probes. The
ZAP *baseline* scan is not enough here, because it only looks and sends no probes. Put
the application and ZAP in a network that has no way out, so that a wrong address in the
plan cannot reach anybody else. Copy the plan and [`ci/reached.php`](ci/reached.php) to
`ci/howdah/` in your repository, and run this from the top of it:

```sh
docker network create --internal scan-net
mkdir -p out events && chmod 777 out events
# your application as "app", port 8000, with howdah-ci.toml and howdah.log = /events/events.log
docker run -d --name app --network scan-net -v "$PWD/events:/events" ... your-test-image
docker run --rm --network scan-net -v "$PWD/ci/howdah/zap-plan.yaml:/zap/zap-plan.yaml:ro" \
  -v "$PWD/out:/zap/wrk" ghcr.io/zaproxy/zaproxy:2.17.1 \
  zap.sh -cmd -silent -autorun /zap/zap-plan.yaml
php ci/howdah/reached.php events/events.log
```

The lab application has two pages that do the same thing. `careless.php` puts `?id=` into
the text of the query, on purpose. `bound.php` uses a bound parameter. ZAP sends both the
same probes, and [`ci/reached.php`](ci/reached.php) prints:

```
Reached a query or a command (fix these):
    10 request(s)  sql_injection_at_query  /careless.php  in /app/careless.php
Odd input was sent here (not a finding by itself):
     4 request(s)  /bound.php
```

`/careless.php` is what to fix, with a bound parameter. The exit code is 1 when
something was reached, so it can fail a build too.

### Read ZAP's own report as well

The two find different things. In the first version of this lab the plan had only ZAP's
general SQL injection rule (40018). It proved the problem in `careless.php` with a
three-character probe, `4-2`, and then stopped testing that page. Howdah logged
nothing for it: it does not remember request values shorter than 8 bytes
(`[sinks.input_correlation] min_value_bytes`). With a second rule (40019, for MySQL) ZAP
sent longer probes and Howdah saw them. So choose the ZAP rules for your database, and
**do not read an empty list as "no problem"**.

- Howdah can only report pages that the scanner found and parameters that it tried. Pages
  behind a login need a ZAP context with a user. Not tested here.
- `input_reaches_sink` is counted the same way, but the lab application has only a careless
  query, not a careless command.
- The lab application runs on PHP's built-in server. Under php-fpm with a front controller
  `uri` is `/index.php` for every page, so use the script name instead.

**Undo:** remove the containers and the network.

## Test these recipes

`lab/integration/ci_recipes.sh` runs both with Howdah 1.11.0 (PHP 8.3), ZAP 2.17.1 and
actionlint 1.7.7. It needs Docker.
