"""Test helper: obfuscate a clean C program the way CTF challenges do.

Usage: python3 obfuscate_c.py input.c seed > output.c

Techniques: IIlIl-style identifiers, keywords and types hidden behind #define macros, a
token-pasting macro that builds function names (P(pri,ntf) -> printf), strings rewritten as
\\x escapes, numbers replaced by arithmetic, and everything squashed onto a few long lines.
"""
import random
import re
import sys

src = open(sys.argv[1]).read()
rng = random.Random(int(sys.argv[2]))

TOKEN = re.compile(r'''(?P<pp>^[ \t]*\#[^\n]*)|(?P<str>"(?:\\.|[^"\\])*")|(?P<chr>'(?:\\.|[^'\\])*')|(?P<num>0[xX][0-9a-fA-F]+[uUlL]*|\d+[uUlL]*)|(?P<id>[A-Za-z_]\w*)|(?P<ws>\s+)|(?P<p>.)''', re.M)
KEYWORDS = {"if", "else", "for", "while", "return", "int", "char", "void", "const", "static", "unsigned", "sizeof", "struct", "switch", "case", "break", "default", "goto"}
KEEP = {"main", "printf", "fgets", "stdin", "strlen", "strcspn", "uint32_t", "size_t", "include", "puts"} | KEYWORDS
used = set()


def obf():
    while True:
        n = "I" + "".join(rng.choice("Il") for _ in range(rng.randint(6, 11)))
        if n not in used:
            used.add(n)
            return n


tokens = [(m.lastgroup, m.group()) for m in TOKEN.finditer(src)]
idents = {t for k, t in tokens if k == "id" and t not in KEEP}
rename = {i: obf() for i in sorted(idents)}
kw_macro = {k: obf() for k in sorted(KEYWORDS)}
paste = obf()

out_pp, out = [], []
for kind, text in tokens:
    if kind == "pp":
        out_pp.append(text.strip())
    elif kind == "ws":
        out.append(" ")
    elif kind == "id":
        if text in kw_macro:
            out.append(kw_macro[text])
        elif text in rename:
            out.append(rename[text])
        elif text == "printf":
            out.append(f"{paste}(pri,ntf)")
        else:
            out.append(text)
    elif kind == "str":
        body = bytes(text[1:-1], "utf-8").decode("unicode_escape").encode("latin-1")
        out.append('"' + "".join(f"\\x{b:02x}" for b in body) + '"')
    elif kind == "num" and rng.random() < 0.7:
        m = re.match(r"(0[xX][0-9a-fA-F]+|\d+)([uUlL]*)", text)
        v = int(m.group(1), 0)
        a = rng.randint(1, 200)
        if v > 0xFFFF:
            out.append(text)
        elif rng.random() < 0.5:
            out.append(f"({v + a}-{a})")
        else:
            out.append(f"(0x{v ^ a:x}^0x{a:x})")
    else:
        out.append(text)

body = re.sub(r" +", " ", "".join(out)).strip()
lines, cur = [], ""
for word in body.split(" "):
    cur += word + " "
    if len(cur) > 160:
        lines.append(cur)
        cur = ""
lines.append(cur)
defines = [f"#define {m} {k}" for k, m in kw_macro.items()] + [f"#define {paste}(a,b) a##b"]
rng.shuffle(defines)
print("\n".join(out_pp + defines + lines))
