# Smarter bans: Howdah logs, other tools decide

Howdah in log mode sees a lot and refuses little. fail2ban, CrowdSec and nginx
can use what it sees: they remember an address, count, combine and react. The
basic setup (3 refused requests, then a ban) is in [README.md](README.md). This
page goes further and uses log-only lines.

| Recipe | Signal | Reaction |
|---|---|---|
| [Slow lane](#1-the-slow-lane-fail2ban-and-nginx) | 10 input findings in 10 minutes | nginx: strict rate limit, no login or upload |
| [Input that reached something](#2-input-that-reached-something-fail2ban) | 3 lines that say a request value changed a query or a command | firewall ban that grows each time |
| [Decoy page](#3-a-decoy-page) | one visit to a page nobody should know | slow lane |
| [Different findings](#4-count-different-findings-fail2ban) | 3 different kinds of finding | slow lane |
| [CrowdSec](#5-crowdsec-captcha-for-a-suspicion-ban-for-a-proof) | 3 different findings; or a probe and then a hit | captcha; or ban |

Everything here was run by `lab/integration/ban_recipes.sh`: Howdah 1.11.0 on
PHP 8.3 with php-fpm, nginx 1.26, fail2ban 1.1.0 and CrowdSec v1.7.0. What was
not run is under [Not tested](#not-tested).

## Read this first: who can you hurt?

A log-only line means "this looked like an attack", not "this person attacks
you". Innocent people, and robots, can cause one:

- **Somebody behind a shared address.** An office, a school or a mobile carrier
  puts many people behind one address. A ban hits all of them.
- **A visitor of another website.** Any page can contain
  `<img src="https://your-site.example/?q=...">` or a form that sends itself. The
  visitor's browser makes the request, and your log shows the visitor's address.
  This works for every finding that a URL or a form can cause, "strong" ones and
  Howdah's `block` lines included.
- **Somebody doing their work.** A person who writes about SQL in a contact form, or
  an administrator in a database tool.
- **A robot that follows a link.** Somebody can publish a link such as
  `https://your-site.example/report?id=1 OR 1=1`. Search engines and link previews open
  it, and their address writes a "strong" line. Recipe 2 lets the real Googlebot
  through with fail2ban's own check (a DNS lookup). CrowdSec's
  `crowdsecurity/seo-bots-whitelist` does it for more search engines
  (`cscli postoverflows install crowdsecurity/seo-bots-whitelist`). Neither knows every
  robot. If search traffic or link previews matter more to you than a firewall ban, use the
  slow lane in recipe 2 too: `action = howdah-nginx-geo[list=%(__name__)s]`. After you
  change the action of a jail that runs, use `fail2ban-client reload --restart`: a plain
  `reload` left the jail without any action when we tried it. The other jails here have no
  check for robots, but only use the slow lane.

So prefer a reaction that is cheap to be wrong about: slow down, ask for a
captcha, close the login page. Keep firewall bans short at first.

Also:

- `client_ip` is `REMOTE_ADDR`. Behind a proxy, restore the real address first
  ([README](README.md#behind-a-proxy-the-client-address)), or you ban your proxy.
- The PHP user can write the event log. Code that runs as that user can get any
  address listed. Keep your office, your monitoring and your proxies in `ignoreip`
  (fail2ban) and in an allowlist (CrowdSec). All reactions here end by themselves.

### Which rules say something about the visitor?

| Rule | Use it for a reaction? | Why |
|---|---|---|
| `sql_injection`, `path_traversal`, `command_injection` | only in numbers, only mild | They judge the shape of a value. Normal text can match. |
| `input_encoding` | no | A site with a wrong charset setting writes it for ordinary visitors ([config.md](../config.md#input_encoding--text-that-is-not-valid-in-the-sites-charset-log-only)). |
| `cgi_arg_injection` | yes | The match is narrow, and ordinary query strings stay clean. It blocks by default. |
| `sql_injection_at_query` | yes, after a check | The value changed the structure of a real query. Exempt SQL consoles and report builders first. |
| `input_reaches_sink` | yes, after a check | The value was in a command or in code, where it acts. Exempt admin tools that run what they are sent. Not with `outbound_url = true`: a webhook sender then writes it by design. |
| `command_exec`, `include`, `eval`, `include_wrapper`, `file_open` and other sink rules | no | They describe what your **code** did. A page that runs a program writes one line per visitor. |
| Layer 4 (`unexpected_binary`, `php_write`, ...) | no, send an alert | If your site was changed by an attacker, every visitor who opens the changed page writes these lines. You would ban your visitors. |

The two "after a check" rules are also a message for you: an application where they
fire has a hole. A ban buys time. Fix the code, or set the rule to `block`.

## 1. The slow lane: fail2ban and nginx

fail2ban puts the address on a list that nginx reads. Listed visitors can still
read your site, at 20 PHP requests per minute, but get `403` on the pages you
choose, such as login and upload. If you were wrong, somebody had a slow half hour.

| File | Install as |
|---|---|
| [`fail2ban/filter.d/howdah-finding.conf`](fail2ban/filter.d/howdah-finding.conf) | `/etc/fail2ban/filter.d/` |
| [`fail2ban/action.d/howdah-nginx-geo.conf`](fail2ban/action.d/howdah-nginx-geo.conf) | `/etc/fail2ban/action.d/` |
| [`fail2ban/jail.d/howdah-suspect.conf`](fail2ban/jail.d/howdah-suspect.conf) | `/etc/fail2ban/jail.d/` |
| [`nginx/howdah-geo.sh`](nginx/howdah-geo.sh) | `/usr/local/sbin/howdah-geo`, owner root, mode 0755 |
| [`nginx/howdah-suspect.conf`](nginx/howdah-suspect.conf) | `/etc/nginx/conf.d/` |
| [`nginx/howdah-suspect-limit.conf`](nginx/howdah-suspect-limit.conf), [`nginx/howdah-suspect-refuse.conf`](nginx/howdah-suspect-refuse.conf) | `/etc/nginx/snippets/` |

Then use the snippets in your server block:

```nginx
location = /login.php {
    include /etc/nginx/snippets/howdah-suspect-refuse.conf;
    # ... your fastcgi lines
}
location ~ \.php$ {
    include /etc/nginx/snippets/howdah-suspect-limit.conf;
    # ... your fastcgi lines
}
```

nginx needs the list file before it starts, so create it once:

```sh
sudo howdah-geo flush howdah-suspect
sudo nginx -t && sudo systemctl reload nginx
sudo fail2ban-regex /var/log/howdah/events.log /etc/fail2ban/filter.d/howdah-finding.conf
sudo fail2ban-client reload
```

**Check it.** List a test address yourself, look, and take it off again:

```sh
sudo fail2ban-client set howdah-suspect banip 203.0.113.5
cat /etc/nginx/howdah/all.geo        # 203.0.113.5 1;
sudo fail2ban-client set howdah-suspect unbanip 203.0.113.5
```

In the lab, a listed address and another one each sent 14 quick requests. The listed
one got 11 answers and 3 times `429`; the other got 14 answers. On the login page they
got `403` and `200`.

**Good to know**

- The addresses come from a log that the PHP user can write. So `howdah-geo` accepts only
  one plain IPv4 or IPv6 address, and nginx tests each new list in a separate
  configuration before it replaces the old one. A refused address makes fail2ban log
  an error, and the old list stays.
- An IPv6 address is listed as its whole `/64`, because one visitor usually has one.
  fail2ban still counts each address alone, so somebody who changes the address for every
  request stays under the limit of ten. Somebody with many `/64` networks can also fill a
  list.
- Each jail has its own list. An address on two lists stays slow until both let go.
- Changes within a second share one nginx reload. A list holds at most 2000
  addresses (`HOWDAH_GEO_MAX`); more are refused, and fail2ban logs an error.
- If your nginx configuration has a mistake, the reload fails, nginx keeps running
  with the old lists, and the message is in `/etc/nginx/howdah/reload.err`. The next
  change after your repair loads everything.
- When fail2ban stops, the lists are emptied. When it starts, running bans come back.
- Every reload starts new nginx workers. Long connections (WebSocket) keep the old
  ones alive for a while.

**Undo it.** Keep this order, so that nginx can start at every moment:

1. Remove the jails that use the list (`howdah-suspect`, `howdah-trap`, `howdah-mix`) and
   run `fail2ban-client reload`.
2. Take the two `include` lines out of your server block.
3. Remove `/etc/nginx/conf.d/howdah-suspect.conf`.
4. Run `nginx -t`, then reload nginx.
5. Only now remove `/etc/nginx/howdah/`, the snippets and `/usr/local/sbin/howdah-geo`.

## 2. Input that reached something: fail2ban

[`jail.d/howdah-strong.conf`](fail2ban/jail.d/howdah-strong.conf) uses the same filter
with three rules: `input_reaches_sink`, `sql_injection_at_query` and
`cgi_arg_injection`. Three lines in ten minutes ban the address with your normal
`banaction`: 10 minutes, then 20, 40 and so on, at most a day.

These lines find what a pattern misses. In the lab, `?id=1 OR 1=1` wrote no
`sql_injection` line at all, but at the query Howdah saw it change the statement:

```json
{"action":"log","client_ip":"198.51.100.23","layer":3,"reason":"get value changes the structure of the query passed to PDO::query (adds tokens in a numeric context)","rule":"sql_injection_at_query",...}
```

Before you enable it, look at who writes such lines today:

```sh
grep -E '"rule":"(input_reaches_sink|sql_injection_at_query)"' /var/log/howdah/events.log
```

Give each legitimate tool an [exception](../exceptions.md). Exempted calls are logged as
`excepted` or not at all, and the filter never counts them.

- fail2ban counts lines, not requests. A page that puts one bad value into three
  queries writes three lines.
- fail2ban forgets old bans after `dbpurgeage`, 1 day by default. For ban times that
  grow over a week, set `dbpurgeage = 8d` in `/etc/fail2ban/fail2ban.local`.
- Leave `bantime.overalljails` off, or a visit to the slow lane counts as an earlier
  ban.

The lab, with ban times cut to seconds, shows the second ban growing:

```
[howdah-strong] Ban 198.51.100.34
[howdah-strong] Increase Ban 198.51.100.34 (2 # 12s -> 2026-12-30 18:20:11)
```

**Undo it.** Remove the jail file and reload. `fail2ban-client unban 203.0.113.5` lets
one address go in every jail.

## 3. A decoy page

Scanners ask for pages like `/old-admin/login.php`. Your visitors do not. nginx answers
"Not found" there and writes the visit to its own log.

| File | Install as |
|---|---|
| [`nginx/howdah-decoy.conf`](nginx/howdah-decoy.conf) | `/etc/nginx/conf.d/` |
| [`nginx/howdah-decoy-location.conf`](nginx/howdah-decoy-location.conf) | `/etc/nginx/snippets/`, and `include` it in your server block |
| [`fail2ban/filter.d/howdah-trap.conf`](fail2ban/filter.d/howdah-trap.conf), [`fail2ban/jail.d/howdah-trap.conf`](fail2ban/jail.d/howdah-trap.conf) | the same folders under `/etc/fail2ban/`, after nginx has created the log |

```json
{"decoy":1,"ts":"1798656064.957","client_ip":"198.51.100.29","uri":"/old-admin/login.php"}
```

The jail puts the address in the slow lane for an hour. It needs recipe 1.

**Why not a Howdah event?** You could let a decoy file run from a `deny_exec_dirs`
directory, and Howdah would log `upload_exec`. Do not: that rule normally means that a
planted file ran on your server. Anybody who opens the decoy could then set off your
break-in alerts, hide a real one among them, or trigger an automatic reaction. If you
have such a decoy already, name its path in `HOWDAH_DECOY_PATHS` (space-separated, exact
`uri` values) for the [monitoring scripts](monitoring.md), and let nothing react to
`upload_exec` by itself.

**Who could open it by accident?**

- *Search engines.* List the path in `robots.txt`. Honest crawlers stay away. Scanners
  that read `robots.txt` to find secrets walk into the decoy.

  ```
  User-agent: *
  Disallow: /old-admin/
  ```

- *Browsers that prefetch, and images on other sites.* Over HTTPS, current browsers
  send `Sec-Fetch-Site`, and `Sec-Purpose` for a prefetch. nginx does not log a visit
  that has one of them. Over plain HTTP browsers do not send `Sec-Fetch-Site`, so use
  the decoy on HTTPS sites only. An attacker can send the header too and stay unseen;
  you lose a signal, and no visitor gets hurt.
- *Link previews.* A chat program that previews a link to the decoy is not a browser and
  is logged. That costs its address an hour in the slow lane.
- *Your own scanners and link checkers.* Put them in `ignoreip`.

Never link to the page. Pick a path that your site never had.

**Undo it.** Remove the jail and run `fail2ban-client reload`. Then take the `include`
line out of your server block, remove `conf.d/howdah-decoy.conf`, run `nginx -t` and
reload nginx.

## 4. Count different findings: fail2ban

One contact form that trips one rule is probably a false alarm, however often it
happens. Three different findings from one address are probably a scanner. fail2ban
cannot ask for "different", but it can read its own log.

[`jail.d/howdah-mix.conf`](fail2ban/jail.d/howdah-mix.conf) has one small jail per rule.
Each notices an address once in 30 minutes and does nothing else. A last jail, with
[`filter.d/howdah-mix.conf`](fail2ban/filter.d/howdah-mix.conf), reads fail2ban's log
and reacts when three of them noticed the same address:

```
[howdah-seen-sql] Ban 198.51.100.22
[howdah-seen-path] Ban 198.51.100.22
[howdah-seen-command] Ban 198.51.100.22
[howdah-mix] Ban 198.51.100.22
```

In the lab, an address that sent the same form 12 times was noticed once and stayed
out of `howdah-mix`. If you use this recipe, you can leave out `howdah-suspect`. The
decoy jail counts as one kind of finding too. The list action comes from recipe 1.

- The `howdah-seen-*` jails show addresses as "banned" in `fail2ban-client status`.
  Nothing is blocked. fail2ban also warns `No actions were defined`; that is intended.
- fail2ban must log to `/var/log/fail2ban.log`, its default on Debian.
- Three different texts in one form can still do it, for example on a forum about
  security. That is why the reaction is the slow lane.

**Undo it.** Remove `jail.d/howdah-mix.conf` and run `fail2ban-client reload`. That ends the
four jails and empties their nginx list. Then remove `filter.d/howdah-mix.conf` and
`/etc/nginx/howdah/howdah-mix.list`. If you left out `howdah-suspect`, you may want it back. To
remove the slow lane as well, continue with the undo of recipe 1.

## 5. CrowdSec: captcha for a suspicion, ban for a proof

These use the parser and acquisition from [README.md](README.md#crowdsec).

| File | What it wants to see |
|---|---|
| [`crowdsec/scenarios/howdah-probe-mix.yaml`](crowdsec/scenarios/howdah-probe-mix.yaml) | three different input findings from one address (`distinct`) |
| [`crowdsec/scenarios/howdah-probe-then-sink.yaml`](crowdsec/scenarios/howdah-probe-then-sink.yaml) | an input finding, then, in another request, a value that reached a query or a command |
| [`crowdsec/scenarios/howdah-trap-plus.yaml`](crowdsec/scenarios/howdah-trap-plus.yaml) | the decoy page and any input finding, in either order |
| [`crowdsec/howdah-profiles.yaml`](crowdsec/howdah-profiles.yaml) | captcha for the first, a ban for the other two: 1 hour, then 2, 3, at most 24 |

Install the profiles **first**, as `/etc/crowdsec/profiles.yaml.local`. Without them the
default profile handles these alerts, and it bans for 4 hours, the mild scenario included.
Then copy the scenarios to `/etc/crowdsec/scenarios/`. For `howdah-trap-plus` you also need
[`parsers/s01-parse/howdah-decoy.yaml`](crowdsec/parsers/s01-parse/howdah-decoy.yaml) and
[`acquis.d/howdah-decoy.yaml`](crowdsec/acquis.d/howdah-decoy.yaml), which read the decoy
log of recipe 3.


```sh
sudo cscli allowlists create howdah-safe -d 'addresses never to act on'
sudo cscli allowlists add howdah-safe 203.0.113.5      # your office, your monitoring
sudo systemctl reload crowdsec
sudo cscli scenarios list
```

What the lab's agent decided:

```
| ID |  Source  |    Scope:Value   |             Reason            |  Action | Events | expiration |
| 4  | crowdsec | Ip:198.51.100.35 | howdah/howdah-probe-then-sink | ban     | 2      | 59m24s     |
| 3  | crowdsec | Ip:198.51.100.30 | howdah/howdah-trap-plus       | ban     | 2      | 1h59m24s   |
| 2  | crowdsec | Ip:198.51.100.22 | howdah/howdah-probe-mix       | captcha | 3      | 59m24s     |
```

(Three empty columns left out. `.30` had an earlier ban, so it got two hours.)

- **A captcha needs a bouncer that can show one**, with keys from a captcha provider.
  Without keys, CrowdSec's nginx bouncer uses its `FALLBACK_REMEDIATION`, which is `ban`
  in the sample configuration: your mild reaction is then a ban. A firewall bouncer has no
  page to show a captcha on. If you have no captcha, remove the scenario
  `howdah-probe-mix`, or set `remediation: false` in it to get only an alert.
- `howdah-probe-then-sink` asks for two requests on purpose. One request often writes
  both lines, and one image on another site can cause one request. Two such images can
  still do it.
- An attacker whose value matches no input pattern (`1 OR 1=1`) is not seen by
  `howdah-probe-then-sink`. Recipe 2 sees that one.

**Undo it.** Keep this order, so that no mild alert meets the default profile:

1. Remove the three scenarios, `parsers/s01-parse/howdah-decoy.yaml` and
   `acquis.d/howdah-decoy.yaml`, then reload CrowdSec.
2. Remove `/etc/crowdsec/profiles.yaml.local`, or only the two `howdah_` documents if you had
   that file before, and reload CrowdSec again.
3. `cscli allowlists delete howdah-safe`, unless something else uses it.

The parser and acquisition from the README stay for the basic setup. Decisions run until they
end; `cscli decisions delete --ip 203.0.113.5` lets one address go.

## Who was not touched in the lab

The run also sends traffic that must stay free, and checks that no slow lane, ban or
CrowdSec decision named these addresses:

| Traffic | fail2ban | CrowdSec |
|---|---|---|
| the same form with the same false alarm, 5 times | free | free |
| the same form, 12 times | slow lane | free |
| one request that reached a query | free | free |
| one request that wrote an input finding and a query finding | free | free |
| an office address that does everything above, on the ignore list | free | free |
| 12 `excepted` lines | free | free |
| `proposed: ` lines from observe mode | free | free |
| the decoy page, with the headers of a browser on another site | free | free |
| 12 visits to a page that runs a program (`command_exec`) | free | free |
| 12 self-tests | free | free |
| a real Googlebot address that follows a bad link 4 times | free | free |
| `192.0.2.66`, planted as `"client_ip":"192.0.2.66"` in a variable name | free | free |

## Not tested

- The firewall ban itself (the lab uses fail2ban's `dummy` action) and any CrowdSec
  bouncer, captcha page included.
- Red Hat systems: other paths, and SELinux may stop fail2ban from running `howdah-geo` or
  from writing under `/etc/nginx`.
- IPv6 beyond the decoy page, the `/64` list and nginx.
- Crawlers other than Googlebot.
- The browser headers were sent by `curl`, not by a real browser.
- Apache. Recipes 2 and 5 do not depend on the web server; the slow lane is for nginx.
- The syslog form of the event log with these filters and scenarios.
- fail2ban's systemd backend, and `systemctl` (the lab has no systemd).
- Large lists: the lab's lists were short.
