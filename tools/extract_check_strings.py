#!/usr/bin/env python3
"""Lists the user-visible English text templates in the C# sources of the checks.

The report is translated by looking up the finished English text, so every sentence that a check can produce needs a German
template in src/ADSecurityScanner.Core/Resources/templates-de.json. This script finds those sentences in the source: plain, verbatim and
interpolated strings (holes become {0}, {1}, ...), concatenations of literals are joined. Texts inside the holes of an interpolated
string (for example the branches of a conditional) are listed on their own.

    python3 tools/extract_check_strings.py                 # writes tools/check-strings.json
    python3 tools/extract_check_strings.py --missing       # only templates without a German entry
    python3 tools/extract_check_strings.py --coverage      # prints the share that has a German entry

Usage of the output: see docs/LOCALIZATION.md.
"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCES = [os.path.join(ROOT, "src", "ADSecurityScanner.Core", d) for d in ("Checks", "Execution", "Scoring", "Models", "Adapters", "Reporting")]
TEMPLATES = os.path.join(ROOT, "src", "ADSecurityScanner.Core", "Resources", "templates-de.json")

# arguments that are metadata of a check (translated through checks-de.json) or not shown
SKIP_PREFIX = re.compile(
    r"(Id|Title|Description|Category|NarrativeId|ExtendedDescription|MitigationGuidance|TierImpact|CvssVector|ReferenceUrl|DetectionGuidance|RiskAndImpact|ValidationSteps)\s*:\s*$")
SKIP_LINE = re.compile(r"Console\.Error|throw new|Debug\.|Trace\.|\[SupportedOSPlatform|nameof\(|DebuggerDisplay|Assert\.")


class Token:
    def __init__(self, kind, text, line, value=None, holes=None):
        self.kind = kind          # 'str' or 'other'
        self.text = text
        self.line = line
        self.value = value        # template text for strings
        self.holes = holes or []  # hole expressions of an interpolated string


def unescape(s):
    out = []
    i = 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            n = s[i + 1]
            out.append({"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\", "'": "'", "0": "\0"}.get(n, "\\" + n))
            i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def scan_interpolated(src, i, line, verbatim, raw_quotes=0):
    """src[i] is the first character after the opening quote. Returns (template, holes, new_index, new_line)."""
    out = []
    holes = []
    n = 0
    while i < len(src):
        c = src[i]
        if raw_quotes:
            if src.startswith('"' * raw_quotes, i):
                i += raw_quotes
                break
        elif c == '"':
            if verbatim and i + 1 < len(src) and src[i + 1] == '"':
                out.append('"')
                i += 2
                continue
            i += 1
            break
        if c == "{":
            if i + 1 < len(src) and src[i + 1] == "{":
                out.append("{")
                i += 2
                continue
            depth = 1
            j = i + 1
            expr_start = j
            while j < len(src) and depth:
                ch = src[j]
                if ch == '"':
                    # nested string inside the hole
                    j += 1
                    while j < len(src) and src[j] != '"':
                        j += 2 if src[j] == "\\" else 1
                elif ch == "'":
                    j += 1
                    while j < len(src) and src[j] != "'":
                        j += 2 if src[j] == "\\" else 1
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            expr = src[expr_start:j]
            holes.append(expr.strip())
            out.append("{%d}" % n)
            n += 1
            line += expr.count("\n")
            i = j + 1
            continue
        if c == "}" and i + 1 < len(src) and src[i + 1] == "}":
            out.append("}")
            i += 2
            continue
        if c == "\\" and not verbatim and not raw_quotes and i + 1 < len(src):
            out.append(src[i:i + 2])
            i += 2
            continue
        if c == "\n":
            line += 1
        out.append(c)
        i += 1
    text = "".join(out)
    return (text if (verbatim or raw_quotes) else unescape(text)), holes, i, line


def tokenize(src):
    tokens = []
    i = 0
    line = 1
    while i < len(src):
        c = src[i]
        if c == "\n":
            line += 1
            i += 1
        elif c in " \t\r":
            i += 1
        elif src.startswith("//", i):
            while i < len(src) and src[i] != "\n":
                i += 1
        elif src.startswith("/*", i):
            end = src.find("*/", i + 2)
            end = len(src) if end < 0 else end + 2
            line += src[i:end].count("\n")
            i = end
        else:
            m = re.match(r'(\$@|@\$|\$|@)?("{3,})?', src[i:i + 8]) if c in '$@"' else None
            if c in '$@"' and m and (m.group(0) or c == '"'):
                prefix = m.group(1) or ""
                quotes = m.group(2) or ""
                if not prefix and not quotes and c != '"':
                    tokens.append(Token("other", c, line))
                    i += 1
                    continue
                start_line = line
                j = i + len(prefix) + len(quotes)
                if not quotes:
                    if j >= len(src) or src[j] != '"':
                        tokens.append(Token("other", c, line))
                        i += 1
                        continue
                    j += 1
                interpolated = "$" in prefix
                verbatim = "@" in prefix
                if interpolated:
                    value, holes, j, line = scan_interpolated(src, j, line, verbatim, len(quotes))
                else:
                    k = j
                    buf = []
                    while k < len(src):
                        if quotes:
                            if src.startswith(quotes, k):
                                k += len(quotes)
                                break
                        elif src[k] == '"':
                            if verbatim and k + 1 < len(src) and src[k + 1] == '"':
                                buf.append('"')
                                k += 2
                                continue
                            k += 1
                            break
                        if src[k] == "\\" and not verbatim and not quotes and k + 1 < len(src):
                            buf.append(src[k:k + 2])
                            k += 2
                            continue
                        if src[k] == "\n":
                            line += 1
                        buf.append(src[k])
                        k += 1
                    raw = "".join(buf)
                    value = raw if (verbatim or quotes) else unescape(raw)
                    holes = []
                    j = k
                if quotes:
                    value = dedent_raw(value)
                tokens.append(Token("str", src[i:j], start_line, value, holes))
                i = j
            elif c == "'":
                j = i + 1
                while j < len(src) and src[j] != "'":
                    j += 2 if src[j] == "\\" else 1
                tokens.append(Token("other", src[i:j + 1], line))
                i = j + 1
            else:
                m = re.match(r"[A-Za-z_][A-Za-z_0-9]*|\d[\w.]*|.", src[i:], re.S)
                tokens.append(Token("other", m.group(0), line))
                i += len(m.group(0))
    return tokens


def dedent_raw(value):
    lines = value.strip("\n").split("\n")
    pad = min((len(x) - len(x.lstrip()) for x in lines if x.strip()), default=0)
    return "\n".join(x[pad:] for x in lines).strip()


def join_concatenations(tokens):
    """'a' + 'b' (also across lines) is one runtime string."""
    out = []
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t.kind == "str" and not (out and out[-1].kind == "other" and out[-1].text == "."):
            value, holes, last = t.value, list(t.holes), t
            j = i + 1
            while j + 1 < len(tokens) and tokens[j].kind == "other" and tokens[j].text == "+" and tokens[j + 1].kind == "str":
                nxt = tokens[j + 1]
                shift = len(holes)
                value += re.sub(r"\{(\d+)\}", lambda m: "{%d}" % (int(m.group(1)) + shift), nxt.value)
                holes += nxt.holes
                last = nxt
                j += 2
            out.append(Token("str", t.text, t.line, value, holes))
            i = j
        else:
            out.append(t)
            i += 1
    return out


def nested_strings(holes, line):
    """Texts inside the holes of an interpolated string (the branches of a conditional, a fallback)."""
    result = []
    for expr in holes:
        if '"' not in expr:
            continue
        for t in join_concatenations(tokenize(expr)):
            if t.kind == "str":
                result.append((t, line))
                for nested in nested_strings(t.holes, line):
                    result.append(nested)
    return result


def is_visible_text(value, nested=False):
    stripped = re.sub(r"\{\d+\}", "", value)
    words = re.findall(r"[A-Za-z][A-Za-z'-]+", stripped)
    if len(words) < 2 and not (len(words) == 1 and len(words[0]) > 5 and " " not in value.strip()) and not (nested and len(words) == 1 and len(words[0]) >= 3):
        return False
    if re.match(r"^\(?[&|(]?\(?(\w+=|!\()", value) or re.match(r"^\(\(?\w+=", value):
        return False                                   # LDAP filter
    if re.match(r"^((CN|OU|DC|HKLM|HKCU|MACHINE|SYSTEM)[=\\\\:]|LDAP://|S-1-|\\\\\\\\|[A-Z]:\\\\)", value):
        return False
    if re.search(r"[\\/]\w+[\\/]", value) and " " not in value.strip():
        return False                                   # path
    if len(words) == 1 and re.search(r"[A-Z][a-z]+[A-Z]", words[0]):
        return False                                   # identifier / attribute name
    return True


def extract_file(path):
    with open(path, encoding="utf-8") as handle:
        src = handle.read()
    lines = src.split("\n")
    tokens = join_concatenations(tokenize(src))
    found = []
    prev = None
    for idx, t in enumerate(tokens):
        if t.kind != "str":
            prev = t
            continue
        line_text = lines[t.line - 1] if t.line - 1 < len(lines) else ""
        before = line_text[: line_text.find(t.text.split("\n")[0][:30])] if t.text[:30] in line_text else ""
        skip = SKIP_LINE.search(line_text) or SKIP_PREFIX.search(before) or "[SupportedOSPlatform" in line_text
        items = [(t, t.line, False)] + [(tok, ln, True) for tok, ln in nested_strings(t.holes, t.line)]
        for tok, ln, is_nested in items:
            value = tok.value
            if not is_visible_text(value, nested=is_nested):
                continue
            if tok is t and skip:
                continue
            found.append({"text": value, "holes": tok.holes, "line": ln})
        prev = t
    return found


def collect():
    result = {}
    for base in SOURCES:
        for dirpath, _, files in os.walk(base):
            if os.sep + "obj" in dirpath or os.sep + "bin" in dirpath:
                continue
            for name in files:
                if name.endswith(".cs"):
                    path = os.path.join(dirpath, name)
                    for item in extract_file(path):
                        entry = result.setdefault(item["text"], {"text": item["text"], "holes": item["holes"], "where": []})
                        entry["where"].append("%s:%d" % (os.path.relpath(path, ROOT), item["line"]))
    return result


def load_templates():
    if not os.path.exists(TEMPLATES):
        return {}
    with open(TEMPLATES, encoding="utf-8") as handle:
        return json.load(handle).get("templates", {})


def main():
    result = collect()
    templates = load_templates()
    entries = sorted(result.values(), key=lambda e: e["where"][0])
    if "--coverage" in sys.argv:
        done = sum(1 for e in entries if e["text"] in templates)
        print("%d of %d templates have a German entry" % (done, len(entries)))
        return
    if "--missing" in sys.argv:
        entries = [e for e in entries if e["text"] not in templates]
    out = os.path.join(ROOT, "tools", "check-strings.json")
    with open(out, "w", encoding="utf-8") as handle:
        json.dump(entries, handle, ensure_ascii=False, indent=1)
    print("wrote %s: %d templates" % (os.path.relpath(out, ROOT), len(entries)))


if __name__ == "__main__":
    main()
