#!/usr/bin/env python3
"""Static scan of a Domain Pack's SQL (GRD-06 rule 3, conformance check E1).

A Domain Pack supplies governed content, rows, and nothing else. This scan
rejects, before the file is ever executed, anything that could change a Core
control or reach outside the database:

  * DDL, privilege changes, dynamic SQL, role or session switches;
  * functions that change settings, read files or execute query text;
  * psql meta-commands other than a few display settings. Conformance loads
    the pack with psql, so an unchecked \\! would run a shell command on the
    machine doing the checking, and \\i or \\gexec would run SQL this scan never saw;
  * psql variable interpolation (:name), which assembles SQL text at load time.

It is a lexer, not a regular expression over text. It follows psql's quoting
rules: '...' and E'...' strings, "..." identifiers, $tag$...$tag$ bodies,
-- and nested /* */ comments. Keywords are checked in code, and inside
dollar-quoted bodies (DO blocks are code). String literals are data and are not
searched for keywords, so a comment or a value cannot hide code and prose cannot
trip the scan. Quoted identifiers are compared case-insensitively, so
"SET_CONFIG"(...) is caught too.

This is the early, reviewable rejection. The enforcement is E2: the pack is
loaded by a login holding nothing but openguard_governance. E3 then proves the
Core catalogue is unchanged.

Usage: scan_pack.py PACK.sql    exit 0 clean, 1 findings, 2 unreadable
"""

import re
import sys

FORBIDDEN_KEYWORDS = {
    "CREATE", "ALTER", "DROP", "GRANT", "REVOKE", "TRUNCATE", "COPY", "EXECUTE", "LOAD", "IMPORT",
    "AUTHORIZATION", "DEFINER", "CALL", "COMMENT", "PREPARE", "VACUUM", "CLUSTER", "REINDEX",
    "REFRESH", "SECURITY", "LISTEN", "NOTIFY",
}
FORBIDDEN_IDENTIFIERS = {
    # settings: session_replication_role = replica disables every trigger
    "set_config", "session_replication_role", "search_path", "standard_conforming_strings",
    # files, large objects, other databases, server control
    "dblink", "dblink_exec", "dblink_connect", "lo_import", "lo_export", "lo_from_bytea", "lo_put",
    "pg_read_file", "pg_read_binary_file", "pg_ls_dir", "pg_stat_file", "pg_file_write",
    "pg_reload_conf", "pg_terminate_backend", "pg_cancel_backend", "pg_rotate_logfile",
    # functions that execute the query text they are given
    "query_to_xml", "query_to_xmlschema", "query_to_xml_and_xmlschema", "cursor_to_xml",
    "table_to_xml", "schema_to_xml", "database_to_xml",
}
ALLOWED_ROLE = "openguard_governance"
ALLOWED_PSQL_SETTINGS = {"QUIET", "ON_ERROR_STOP", "VERBOSITY", "ECHO", "SHOW_CONTEXT"}

_WORD = re.compile(r"[A-Za-z_\x80-￿][A-Za-z0-9_$\x80-￿]*")
_DOLLAR_TAG = re.compile(r"\$([A-Za-z_\x80-￿][A-Za-z0-9_\x80-￿]*)?\$")


class ScanError(Exception):
    pass


def lex(text, top_level=True, base_line=1):
    """Yield (kind, value, line). kinds: word, qident, string, dollar, meta, interp, punct."""
    i, n, line = 0, len(text), base_line
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif c.isspace():
            i += 1
        elif text.startswith("--", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            depth, j = 1, i + 2
            while depth:
                if j >= n:
                    raise ScanError("line %d: unterminated /* comment" % line)
                if text.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            line += text.count("\n", i, j)
            i = j
        elif c in "eE" and i + 1 < n and text[i + 1] == "'" and not _word_char_before(text, i):
            j, buf = i + 2, []
            while True:
                if j >= n:
                    raise ScanError("line %d: unterminated E'' string" % line)
                if text[j] == "\\" and j + 1 < n:
                    buf.append(text[j:j + 2])
                    j += 2
                elif text[j] == "'" and text.startswith("''", j):
                    buf.append("'")
                    j += 2
                elif text[j] == "'":
                    j += 1
                    break
                else:
                    buf.append(text[j])
                    j += 1
            yield ("string", "".join(buf), line)
            line += text.count("\n", i, j)
            i = j
        elif c == "'":
            j = i + 1
            while True:
                k = text.find("'", j)
                if k < 0:
                    raise ScanError("line %d: unterminated string" % line)
                if text.startswith("''", k):
                    j = k + 2
                    continue
                break
            yield ("string", text[i + 1:k].replace("''", "'"), line)
            line += text.count("\n", i, k + 1)
            i = k + 1
        elif c == '"':
            j = i + 1
            while True:
                k = text.find('"', j)
                if k < 0:
                    raise ScanError("line %d: unterminated quoted identifier" % line)
                if text.startswith('""', k):
                    j = k + 2
                    continue
                break
            yield ("qident", text[i + 1:k].replace('""', '"'), line)
            line += text.count("\n", i, k + 1)
            i = k + 1
        elif c == "$" and _DOLLAR_TAG.match(text, i) and not _word_char_before(text, i):
            tag = _DOLLAR_TAG.match(text, i).group(0)
            k = text.find(tag, i + len(tag))
            if k < 0:
                raise ScanError("line %d: unterminated dollar-quoted body %s" % (line, tag))
            yield ("dollar", (text[i + len(tag):k], line), line)
            line += text.count("\n", i, k + len(tag))
            i = k + len(tag)
        elif c == "\\":
            if not top_level:
                yield ("punct", c, line)
                i += 1
                continue
            j = text.find("\n", i)
            j = n if j < 0 else j
            yield ("meta", text[i:j].strip(), line)
            i = j
        elif c == ":" and text.startswith("::", i):
            yield ("punct", "::", line)
            i += 2
        elif c == ":" and top_level and i + 1 < n and (text[i + 1] in "'\"{" or _WORD.match(text, i + 1)):
            yield ("interp", text[i:i + 2], line)
            i += 1
        else:
            m = _WORD.match(text, i)
            if m:
                yield ("word", m.group(0), line)
                i = m.end()
            else:
                yield ("punct", c, line)
                i += 1


def _word_char_before(text, i):
    return i > 0 and (text[i - 1].isalnum() or text[i - 1] in "_$")


def scan(text):
    findings = []
    _scan(text, True, 1, findings)
    return findings


def _scan(text, top_level, base_line, findings):
    tokens = list(lex(text, top_level, base_line))
    for idx, (kind, value, line) in enumerate(tokens):
        if kind == "dollar":
            body, body_line = value
            _scan(body, False, body_line, findings)
        elif kind == "meta":
            parts = value.split()
            name = parts[0] if parts else value
            if name in ("\\set", "\\unset") and len(parts) >= 2 and parts[1] in ALLOWED_PSQL_SETTINGS \
                    and len(parts) <= 3 and all(re.fullmatch(r"[A-Za-z0-9_]+", p) for p in parts[1:]):
                continue
            findings.append("line %d: psql meta-command %s is not permitted in a pack" % (line, name))
        elif kind == "interp":
            findings.append("line %d: psql variable interpolation %s... is not permitted in a pack" % (line, value))
        elif kind in ("word", "qident"):
            upper, lower = value.upper(), value.lower()
            if kind == "word" and upper in FORBIDDEN_KEYWORDS:
                findings.append("line %d: %s is not permitted in a pack (DDL, privilege, dynamic SQL or session change)"
                                % (line, upper))
            if lower in FORBIDDEN_IDENTIFIERS:
                findings.append("line %d: %s is not permitted in a pack" % (line, lower))
            if kind == "word" and upper == "ROLE" and idx > 0 and _is_word(tokens[idx - 1], "SET"):
                target = tokens[idx + 1] if idx + 1 < len(tokens) else None
                if target is None or target[0] not in ("word", "qident") or target[1].lower() != ALLOWED_ROLE:
                    findings.append("line %d: SET ROLE to anything but %s is not permitted" % (line, ALLOWED_ROLE))
    return findings


def _is_word(token, word):
    return token[0] == "word" and token[1].upper() == word


def main(argv):
    if len(argv) != 2:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    try:
        with open(argv[1], encoding="utf-8") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError) as e:
        print("cannot read %s: %s" % (argv[1], e), file=sys.stderr)
        return 2
    try:
        findings = scan(text)
    except ScanError as e:
        findings = ["cannot scan: %s (a pack must be plainly lexable)" % e]
    for f in findings:
        print(f)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
