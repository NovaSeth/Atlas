"""Shell words and operators, including quoted text, substitutions and heredocs."""

import re

import tg_core

SEPARATORS = frozenset({";", "&", "&&", "||", "|", "|&"})


OPERATORS = (
    "&>>",
    "<<<",
    "&&",
    "||",
    "|&",
    ";;",
    "&>",
    ">>",
    ">|",
    "<<",
    "<>",
    ">&",
    "<&",
    "|",
    "&",
    ";",
    "<",
    ">",
    "(",
    ")",
)


class Text(str):
    """The text of a word after quote removal, with what the lexer knew about its quoting (D-AM-47): `unres` is
    True when bash would expand the word (a bare `$` or backtick, glob, brace or `~user`), `lit_tilde` when its
    leading `~` was quoted (a literal name, not the home directory). A slice or a split keeps both flags."""

    unres = False
    lit_tilde = False

    def _like(self, value):
        t = Text(value)
        t.unres, t.lit_tilde = self.unres, self.lit_tilde
        return t

    def __getitem__(self, key):
        r = str.__getitem__(self, key)
        return self._like(r) if isinstance(key, slice) else r

    def partition(self, sep):
        a, b, c = str.partition(self, sep)
        return self._like(a), b, self._like(c)

    def split(self, *args):
        return [self._like(x) for x in str.split(self, *args)]


class Word:
    __slots__ = ("value", "unquoted", "first_unquoted", "expands", "heredoc")

    def __init__(self):
        self.heredoc = None  # body text when this word is a here-document delimiter
        self.value = []
        self.unquoted = []  # characters that bash would still interpret (globs, braces, $)
        self.first_unquoted = None
        self.expands = False  # parameter/command expansion, unquoted or inside double quotes

    def add(self, text, quoted, literal_dollar=False):
        if not quoted:
            if ("$" in text and not literal_dollar) or "`" in text:
                self.expands = True
            if not self.value and self.first_unquoted is None and text:
                self.first_unquoted = text[0]
            self.unquoted.append(text)
        elif not self.value and self.first_unquoted is None:
            self.first_unquoted = ""
        self.value.append(text)

    def text(self):
        t = Text("".join(self.value))
        t.unres = self.bare_expansion(t)
        t.lit_tilde = t.startswith("~") and self.first_unquoted != "~"
        return t

    def bare_expansion(self, text):
        """D-AM-47: bash expands this word: a bare or double-quoted `$` or backtick, a bare glob or brace character,
        a bare `~` that is not the home directory. Quoted or escaped metacharacters are literal text."""
        raw = self.raw_unquoted()
        if self.expands or any(c in raw for c in "*?{}") or "]" in raw[raw.find("[") + 1 :] and "[" in raw:
            return True
        return self.first_unquoted == "~" and text != "~" and not text.startswith("~/")

    def raw_unquoted(self):
        return "".join(self.unquoted)


def _starts_expansion(s, i, quoted=False):
    """D-AM-47 (fix r2): the `$` before s[i] starts an expansion (a name, a digit, `{`, `(`, `[`, a special parameter,
    `$'..'` or `$".."` outside quotes). A `$` at the end of the word or before anything else is a literal character."""
    return i < len(s) and (s[i].isalnum() or s[i] in "_{([$?!#-@*" or (not quoted and s[i] in "'\""))


def tokenize(s):
    """Split a bash command into ('w', Word) and ('op', str) tokens. Raises ParseError."""
    toks = []
    word = None
    line_start = 0  # index in toks where the current logical line begins
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c in " \t":
            if word is not None:
                toks.append(("w", word))
                word = None
            i += 1
            continue
        if c in "\n\r":
            if word is not None:
                toks.append(("w", word))
                word = None
            toks.append(("op", "\n"))
            i = _read_heredocs(s, i + 1, toks, line_start) if c == "\n" else i + 1
            line_start = len(toks)
            continue
        if c == "'":
            j = s.find("'", i + 1)
            if j < 0:
                raise tg_core.ParseError("quote")
            word = word or Word()
            word.add(s[i + 1 : j], True)
            i = j + 1
            continue
        if c == '"':
            j = i + 1
            part = []
            dq_expands = False
            while True:
                if j >= n:
                    raise tg_core.ParseError("dquote")
                d = s[j]
                if d == "\\" and j + 1 < n and s[j + 1] in '"\\$`\n':
                    if s[j + 1] != "\n":  # D-AM-22: bash deletes backslash-newline (a line continuation)
                        part.append(s[j + 1])
                    j += 2
                    continue
                if d == '"':
                    break
                if d == "`" or (d == "$" and _starts_expansion(s, j + 1, True)):
                    dq_expands = True
                part.append(d)
                j += 1
            word = word or Word()
            word.add("".join(part), True)
            word.expands = word.expands or dq_expands
            i = j + 1
            continue
        if c == "\\":
            if i + 1 >= n:
                raise tg_core.ParseError("escape")
            if s[i + 1] == "\n":  # D-AM-22: a line continuation joins the text on both sides (the word goes on)
                i += 2
                continue
            word = word or Word()
            word.add(s[i + 1], True)
            i += 2
            continue
        if c in "|&;<>()":
            fd = ""
            if word is not None:
                t = word.text()
                if c in "<>" and t.isdigit() and word.raw_unquoted() == t:
                    fd = t
                else:
                    toks.append(("w", word))
                word = None
            for op in OPERATORS:
                if s.startswith(op, i):
                    toks.append(("op", fd + op))
                    i += len(op)
                    break
            continue
        word = word or Word()
        word.add(c, False, c == "$" and not _starts_expansion(s, i + 1))
        i += 1
    if word is not None:
        toks.append(("w", word))
    return toks


def _read_heredocs(s, pos, toks, line_start):
    """At a newline (s[pos-1]) after toks[line_start:]: read the bodies of the here-documents opened on
    that line (`<<`, `<<-` followed by a delimiter word) and store each on its delimiter Word. Returns the
    position after the last body. A body is data until the delimiter line; it is not tokenized."""
    n = len(s)
    j = line_start
    while j < len(toks) - 1:
        kind, v = toks[j]
        if kind == "op" and re.fullmatch(r"\d*<<", v) and toks[j + 1][0] == "w":
            delim_word = toks[j + 1][1]
            delim = delim_word.text()
            lines = []
            found = False
            while pos < n:
                e = s.find("\n", pos)
                line = s[pos:] if e < 0 else s[pos:e]
                pos = n if e < 0 else e + 1
                if line == delim or (delim.startswith("-") and line.lstrip("\t") == delim[1:]):  # <<-
                    found = True
                    break
                lines.append(line)
            delim_word.heredoc = "\n".join(lines)
            if not found:
                pos = n
        j += 1
    return pos


def segments(toks):
    """Simple commands: lists of tokens between separators (newline counts as a separator)."""
    return [seg for seg, _ in segments_with_sep(toks)]


def segments_with_sep(toks):
    """(tokens of a simple command, separator that follows it or None at the end)."""
    segs, cur = [], []
    for kind, v in toks:
        if kind == "op" and (v in SEPARATORS or v == "\n"):
            segs.append((cur, v))
            cur = []
        else:
            cur.append((kind, v))
    segs.append((cur, None))
    return segs


def words_of(seg):
    return [v.text() for k, v in seg if k == "w"]


def _read_backtick(s, i):
    """(body, index after the closing backtick) of a backtick substitution whose body starts at s[i]. Inside it a
    backslash only escapes `$`, a backtick and a backslash (the backslash is dropped). An unterminated one runs to the
    end of the text (fail closed: the rest is judged as a command)."""
    out = []
    n = len(s)
    while i < n:
        c = s[i]
        if c == "`":
            return "".join(out), i + 1
        if c == "\\" and i + 1 < n and s[i + 1] in "$`\\":
            out.append(s[i + 1])
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out), n


def _heredoc_delimiter(s, i):
    """(delimiter, index after the word, quoted) of the here-document word at s[i:] (blanks skipped, quotes removed).
    `quoted` is True when any part of the word is quoted or escaped: the body is then literal text."""
    n = len(s)
    while i < n and s[i] in " \t":
        i += 1
    out, quoted = [], False
    while i < n and s[i] not in " \t\n|&;<>()":
        c = s[i]
        if c in "'\"":
            j = s.find(c, i + 1)
            if j < 0:
                return "".join(out), n, True
            out.append(s[i + 1 : j])
            i, quoted = j + 1, True
        elif c == "\\" and i + 1 < n:
            out.append(s[i + 1])
            i, quoted = i + 2, True
        else:
            out.append(c)
            i += 1
    return "".join(out), i, quoted


def _text_backticks(text):
    """The backtick bodies of a here-document body with an unquoted delimiter: quotes are plain characters there, a
    backslash escapes only `$`, a backtick and a backslash."""
    out, i, n = [], 0, len(text)
    while i < n:
        if text[i] == "\\":
            i += 2
        elif text[i] == "`":
            body, i = _read_backtick(text, i + 1)
            out.append(body)
        else:
            i += 1
    return out


def _read_heredoc_bodies(s, i, pending, bodies):
    """s[i:] starts after a newline: skip the bodies of the here-documents opened on the line before it; the backticks
    of a body with an unquoted delimiter run (D-AM-47), so they join `bodies`. Returns the index after the bodies. A
    body whose delimiter line never comes hides nothing (fail closed): the scan goes on from where the body began."""
    n = len(s)
    for delim, strip, quoted in pending:
        start, lines, found = i, [], False
        while i < n and not found:
            e = s.find("\n", i)
            line = s[i:] if e < 0 else s[i:e]
            i = n if e < 0 else e + 1
            found = (line.lstrip("\t") if strip else line) == delim
            if not found:
                lines.append(line)
        if not found:
            return start
        if not quoted:
            bodies.extend(_text_backticks("\n".join(lines)))
    return i


def _skip_double_quotes(s, i, bodies):
    """s[i] follows an opening double quote: collect the backticks that run inside and return the index after the
    closing quote."""
    n = len(s)
    while i < n and s[i] != '"':
        if s[i] == "\\" and i + 1 < n and s[i + 1] in '"\\$`\n':
            i += 2
        elif s[i] == "`":
            body, i = _read_backtick(s, i + 1)
            bodies.append(body)
        else:
            i += 1
    return i + 1


class _BacktickScan:
    """D-AM-47: one pass over a command text that collects the backtick bodies bash executes, with the quote and
    escape context of the lexer. `stack` holds the open contexts: "{" for `${`, "(" for a parenthesis and "A" for each
    of the two parentheses of `((`. Inside any of them, and inside `[[ ]]`, a `#` is no comment; inside arithmetic a
    `<<` is a shift. When the scanner is not sure, the text stays code: the backticks in it run."""

    def __init__(self, s):
        self.s = s
        self.i = 0
        self.bodies = []
        self.pending = []  # (delimiter, strip tabs, quoted) of the here-documents opened on this line
        self.stack = []
        self.dbl = 0  # depth of `[[ ... ]]`
        self.word_start = True  # a `#` here begins a comment

    def run(self):
        while self.i < len(self.s):
            start, self.word_start = self.word_start, False
            self.step(self.s[self.i], start)
        return self.bodies

    def step(self, c, start):
        s, i = self.s, self.i
        if c == "\n":
            self.i = _read_heredoc_bodies(s, i + 1, self.pending, self.bodies)
            self.pending, self.word_start = [], True
        elif c in " \t":
            self.i, self.word_start = i + 1, True
        elif c == "#" and start and not self.stack and not self.dbl:
            j = s.find("\n", i)
            self.i = len(s) if j < 0 else j
        elif c == "\\":
            self.i = i + 2
        elif c in "'\"`":
            self.quoted(c)
        elif c in "$()}[]":
            self.bracket(c, start)
        elif s.startswith("<<", i):
            self.heredoc()
        else:
            self.i, self.word_start = i + 1, c in ";&|<>"

    def quoted(self, c):
        s, i = self.s, self.i
        if c == "'":
            j = s.find("'", i + 1)
            self.i = i + 1 if j < 0 else j + 1  # an unterminated quote is plain text (fail closed)
        elif c == '"':
            self.i = _skip_double_quotes(s, i + 1, self.bodies)
        else:
            body, self.i = _read_backtick(s, i + 1)
            self.bodies.append(body)

    def bracket(self, c, start):
        s, i = self.s, self.i
        self.i = i + 1
        if start and s.startswith("[[", i) and s[i + 2 : i + 3] in ("", " ", "\t", "\n"):
            self.dbl, self.i = self.dbl + 1, i + 2
        elif start and s.startswith("]]", i):
            self.dbl, self.i = max(0, self.dbl - 1), i + 2
        elif s.startswith("$((", i) or s.startswith("((", i):
            self.stack += ["A", "A"]
            self.i = i + (3 if c == "$" else 2)
        elif s.startswith("${", i) or s.startswith("$(", i):
            self.stack.append("{" if s[i + 1] == "{" else "(")
            self.i = i + 2
        elif c == "(":
            self.stack.append("(")
        elif c == ")" and self.stack:
            self.stack.pop()
        elif c == "}" and self.stack[-1:] == ["{"]:
            self.stack.pop()

    def heredoc(self):
        s, i = self.s, self.i
        if s.startswith("<<<", i):
            self.i, self.word_start = i + 3, True
        elif "A" in self.stack:
            self.i = i + 2  # a shift, not a here-document
        else:
            strip = s.startswith("-", i + 2)
            delim, self.i, quoted = _heredoc_delimiter(s, i + 3 if strip else i + 2)
            self.pending.append((delim, strip, quoted))


def backtick_bodies(s):
    """D-AM-47: the bodies of the backtick substitutions of the command text `s` that bash executes: a backtick in
    single quotes, after a backslash, in a comment or in the body of a here-document with a quoted delimiter is
    literal text; one in double quotes, bare or in the body of a here-document with an unquoted delimiter runs. A
    nested pair (`\\``) is left in the body for the caller to read again."""
    return _BacktickScan(s).run()
