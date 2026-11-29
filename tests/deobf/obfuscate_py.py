"""Test helper: obfuscate a clean Python program the way CTF challenges do.

Usage: python3 obfuscate_py.py input.py seed > output.py

Techniques: IIlIl-style names, strings rebuilt with chr()/base64/hex, numbers replaced by
arithmetic, inverted ifs, opaque predicates with dead branches, single-expression functions
turned into lambdas, builtins reached through aliases and getattr, imports via __import__,
and the whole module wrapped in two exec(zlib/base64) layers.
"""
import ast
import base64
import builtins
import random
import sys
import zlib

src = open(sys.argv[1]).read()
rng = random.Random(int(sys.argv[2]))
tree = ast.parse(src)

# ---- 1. collect user-defined names -----------------------------------------------------------
defined = set()
for n in ast.walk(tree):
    if isinstance(n, (ast.FunctionDef, ast.ClassDef)):
        defined.add(n.name)
    elif isinstance(n, ast.arg):
        defined.add(n.arg)
    elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
        defined.add(n.id)
    elif isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "self":
        defined.add(n.attr)
defined -= {"self", "main"} | set(dir(builtins))
defined = {d for d in defined if not (d.startswith("__") and d.endswith("__"))}
used = set()


def obf_name():
    while True:
        n = "".join(rng.choice("Il") for _ in range(rng.randint(8, 14)))
        n = "I" + n
        if n not in used:
            used.add(n)
            return n


names = {d: obf_name() for d in sorted(defined)}
names["main"] = obf_name()
builtin_alias = {b: obf_name() for b in ["print", "len", "range", "bytes", "enumerate", "ord", "chr", "input", "sorted", "int"]}
module_alias = {}


def lit_str(s):
    k = rng.randint(0, 2)
    if k == 0:
        return ast.parse("''.join(%s(c) for c in %r)" % (builtin_alias["chr"], [ord(c) for c in s]), mode="eval").body
    if k == 1:
        return ast.parse("__import__('base64').b64decode(%r).decode()" % base64.b64encode(s.encode()).decode(), mode="eval").body
    return ast.parse("bytes.fromhex(%r).decode()" % s.encode().hex(), mode="eval").body


def lit_int(v):
    a = rng.randint(1, 999)
    k = rng.randint(0, 2)
    if k == 0:
        return ast.parse("(%d - %d)" % (v + a, a), mode="eval").body
    if k == 1:
        return ast.parse("(%d ^ %d)" % (v ^ a, a), mode="eval").body
    return ast.parse("(%d * %d + %d)" % (v // 7, 7, v % 7), mode="eval").body if v >= 0 else ast.Constant(v)


class Obf(ast.NodeTransformer):
    def visit_Import(self, node):
        out = []
        for a in node.names:
            alias = names.get(a.asname or a.name) or obf_name()
            module_alias[a.asname or a.name] = alias
            out.append(ast.parse("%s = __import__(%r)" % (alias, a.name)).body[0])
        return out

    def visit_Name(self, node):
        if node.id in module_alias:
            return ast.copy_location(ast.Name(module_alias[node.id], node.ctx), node)
        if node.id in names:
            node.id = names[node.id]
        elif node.id in builtin_alias and isinstance(node.ctx, ast.Load):
            node.id = builtin_alias[node.id]
        return node

    def visit_Global(self, node):
        node.names = [names.get(n, n) for n in node.names]
        return node

    visit_Nonlocal = visit_Global

    def visit_arg(self, node):
        node.arg = names.get(node.arg, node.arg)
        return node

    def visit_keyword(self, node):
        self.generic_visit(node)
        if node.arg in names:
            node.arg = names[node.arg]
        return node

    def visit_Attribute(self, node):
        self.generic_visit(node)
        if isinstance(node.value, ast.Name) and node.attr in names and node.value.id in ("self", names.get("self", "self")):
            node.attr = names[node.attr]
        elif node.attr in names and isinstance(node.value, ast.Name) and node.value.id not in module_alias.values():
            node.attr = names[node.attr]
        return node

    def visit_JoinedStr(self, node):
        # Rename inside {...} parts; the literal parts of an f-string must stay plain strings.
        for v in node.values:
            if isinstance(v, ast.FormattedValue):
                v.value = self.visit(v.value)
        return node

    def visit_Constant(self, node):
        if isinstance(node.value, bool) or node.value is None:
            return node
        if isinstance(node.value, str) and node.value and rng.random() < 0.9:
            return lit_str(node.value)
        if isinstance(node.value, bytes) and node.value:
            return ast.parse("bytes.fromhex(%r)" % node.value.hex(), mode="eval").body
        if isinstance(node.value, int) and rng.random() < 0.7:
            return lit_int(node.value)
        return node

    def visit_FunctionDef(self, node):
        self.generic_visit(node)
        node.name = names.get(node.name, node.name)
        # single `return expr` with no defaults/decorators -> lambda
        if (len(node.body) == 1 and isinstance(node.body[0], ast.Return) and node.body[0].value is not None
                and not node.decorator_list and not node.args.defaults and not node.args.kw_defaults
                and not node.args.vararg and not node.args.kwarg and not node.args.kwonlyargs):
            lam = ast.Lambda(args=node.args, body=node.body[0].value)
            return ast.copy_location(ast.Assign(targets=[ast.Name(node.name, ast.Store())], value=lam), node)
        node.body = self.opaque(node.body)
        return node

    def visit_ClassDef(self, node):
        self.generic_visit(node)
        node.name = names.get(node.name, node.name)
        return node

    def visit_If(self, node):
        self.generic_visit(node)
        neg = ast.UnaryOp(ast.Not(), node.test)
        if node.orelse:
            return ast.copy_location(ast.If(test=neg, body=node.orelse, orelse=node.body), node)
        return ast.copy_location(ast.If(test=neg, body=[ast.Pass()], orelse=node.body), node)

    def opaque(self, body):
        out = []
        for st in body:
            if rng.random() < 0.35 and not isinstance(st, (ast.Return, ast.Global, ast.Nonlocal)) and not isinstance(st, ast.FunctionDef):
                a = rng.randint(2, 50)
                junk = ast.parse("%s = %d" % (obf_name(), rng.randint(0, 9999))).body
                test = ast.parse("%d * %d == %d" % (a, a, a * a), mode="eval").body
                out.append(ast.If(test=test, body=[st], orelse=junk))
            else:
                out.append(st)
        return out


tree = Obf().visit(tree)
tree.body = Obf().opaque(tree.body)
prelude = []
for b, alias in builtin_alias.items():
    if rng.random() < 0.5:
        prelude.append("%s = getattr(__import__('builtins'), %r)" % (alias, b))
    else:
        prelude.append("%s = %s" % (alias, b))
code = "\n".join(prelude) + "\n" + ast.unparse(ast.fix_missing_locations(tree)) + "\n"


def wrap(c):
    payload = base64.b64encode(zlib.compress(c.encode())).decode()
    return "exec(__import__('zlib').decompress(__import__('base64').b64decode(%r)))\n" % payload


print("# protected script\n" + wrap(wrap(code)), end="")
