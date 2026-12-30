# Shared by howdah-textfile and howdah-notify: turns one line of the event log
# into checked values. The PHP user can write anything into the log, so nothing
# else from a line may be used without checking it.

# Every rule and its layer, from docs/log-schema.md. A rule that is not here
# (a newer Howdah, or an invented name) becomes "unknown".
def known_rules: {
  max_parts: 1, max_files: 1, max_part_headers: 1, max_part_header_bytes: 1, max_field_name_len: 1,
  max_filename_len: 1, parse_memory_budget: 1, malformed_multipart: 1, upload_progress_abuse: 1,
  self_test: 1, max_input_vars: 1, max_input_nesting_depth: 1, max_input_key_bytes: 1,
  max_request_headers: 1, max_request_header_bytes: 1, out_of_memory: 1, startup_fatal: 1,
  fatal_recycle: 1, fastcgi_smuggle: 1, post_too_large: 1, nesting_budget: 1,
  parse_memory_estimate: 1, nested_request: 1, aborted_include: 1, multipart_not_allowed: 1,
  sql_injection: 2, path_traversal: 2, command_injection: 2, cgi_arg_injection: 2,
  status_injection: 2, input_encoding: 2,
  command_exec: 3, include: 3, eval: 3, unserialize: 3, phar: 3, ssrf: 3, include_wrapper: 3,
  file_open: 3, input_reaches_sink: 3, sql_injection_at_query: 3, tls_scheme_case: 3,
  phar_signature: 3, soap_request: 3, mysql_escape: 3, mail_injection: 3, preg_eval: 3,
  create_function: 3, assert_string: 3, dangerous_callback: 3, xxe: 3, tls_verify: 3,
  upload_exec: 4, unexpected_binary: 4, unexpected_egress: 4, php_write: 4, file_delete: 4,
  secret_read: 4, risky_env: 4
};

# No control character of a log string gets out of here: a tab or a line break
# could otherwise pass for one of our own separators.
def no_controls:
  if test("\\p{Cc}|\u2028|\u2029") | not then . else explode
  | map(if . < 32 or (. >= 127 and . < 160) or . == 8232 or . == 8233 then 63 else . end) | implode end;

# line_json: the object in a line, or null. Something written without a line
# break ("{" is enough) sticks to the next event and breaks it. So if, and only
# if, the whole line does not parse, try again from the last {"action": in it.
# Inside a string of a real event the quotes are written \", so this text can
# only be the start of an event.
def line_json:
  (sub("\\A[^{]*"; "") | (fromjson? // null)) as $e
  | if ($e | type) == "object" then $e
    else (split("{\"action\":")) as $p
      | if ($p | length) < 2 then null
        else ("{\"action\":" + $p[-1] | (fromjson? // null)) as $e
          | if ($e | type) == "object" then $e + { glued: true } else null end end
    end;

# event($now; $decoys): null for a line that is not an event, else
# { rule, action, layer, ts, uri, ip, file, glued }. $decoys is a list of paths.
# glued: the line held something else as well.
#
# An upload_exec line of a decoy page gets the layer "decoy", because any
# visitor can cause it. Only that rule: if somebody replaces the decoy's file
# with a real shell, its other Layer 4 lines still count as Layer 4.
def event($now; $decoys):
  line_json as $e
  | if $e == null or ($e.rule | type) != "string" then null
    else
      ($e.rule | if known_rules[.] then . else "unknown" end) as $rule
      | ($e.uri | if type == "string" then . else "" end) as $uri
      | { rule: $rule,
          action: (if $e.action == "log" and ($e.reason | type == "string" and startswith("proposed: ")) then "proposed"
                   elif $e.action == "log" or $e.action == "block" or $e.action == "excepted" then $e.action
                   else "other" end),
          layer: (if $rule == "upload_exec" and any($decoys[]; . == $uri) then "decoy"
                  elif $rule != "unknown" then known_rules[$rule] | tostring
                  elif ($e.layer | type == "number" and . >= 1 and . <= 9 and . == floor) then $e.layer | tostring
                  else "0" end),
          ts: ($e.ts | if type == "string" and test("\\A[0-9]{10,16}\\z")
                       then [(tonumber / 1000 | floor), $now] | min else $now end),
          uri: ($uri[0:200] | no_controls),
          ip: ($e.client_ip | if type == "string" then .[0:64] | no_controls else "" end),
          file: ($e.script_sha256 | if type == "string" and test("\\A[0-9a-f]{64}\\z") then .[0:8] else "" end),
          glued: ($e.glued == true) }
    end;
