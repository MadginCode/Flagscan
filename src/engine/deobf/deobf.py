"""flagscan Python deobfuscator.

Reads Python source on stdin and writes a JSON result on stdout. The input is never executed:
it is parsed with `ast`, rewritten, and printed back with `ast.unparse`. The only code that runs
is a small whitelist of pure functions (base64, zlib, chr, str methods, arithmetic ...) applied
to constant values, with size limits, to turn things like ''.join(chr(c) for c in [...]) or
exec(zlib.decompress(base64.b64decode('...'))) back into readable literals and code.

Usage: python3 deobf.py [--rename-all] < input.py > result.json
"""
import ast
import base64
import binascii
import builtins
import bz2
import codecs
import json
import keyword
import lzma
import re
import sys
import threading
import zlib

MAX_CONST = 1 << 20      # largest folded string/bytes
MAX_ITEMS = 100_000      # largest folded list / range
MAX_ROUNDS = 25
NOTE = "__FLAGSCAN_NOTE__"
RENAME_ALL = "--rename-all" in sys.argv


class Unfoldable(Exception):
    pass


def check_size(v):
    if isinstance(v, (str, bytes, bytearray)) and len(v) > MAX_CONST:
        raise Unfoldable
    if isinstance(v, (list, tuple, set, dict)) and len(v) > MAX_ITEMS:
        raise Unfoldable
    if isinstance(v, int) and not isinstance(v, bool) and v.bit_length() > 4096:
        raise Unfoldable
    return v


def bounded(fn, data):
    """Decompress with an output cap (zip-bomb guard)."""
    if fn == "zlib":
        for wbits in (15, -15, 31, 47):
            try:
                d = zlib.decompressobj(wbits)
                out = d.decompress(data, MAX_CONST)
                if out:
                    return out
            except zlib.error:
                continue
        raise Unfoldable
    if fn == "bz2":
        d = bz2.BZ2Decompressor()
        return d.decompress(data, MAX_CONST)
    if fn == "lzma":
        d = lzma.LZMADecompressor()
        return d.decompress(data, MAX_CONST)
    raise Unfoldable


def _decompress(fn):
    return lambda data, *a, **k: bounded(fn, bytes(data))


# Whitelisted module functions that are safe to run on constants.
SAFE_MODULE_FUNCS = {
    ("base64", n): getattr(base64, n)
    for n in ["b64decode", "b64encode", "b32decode", "b32encode", "b16decode", "b16encode", "b85decode",
              "b85encode", "a85decode", "a85encode", "urlsafe_b64decode", "urlsafe_b64encode",
              "standard_b64decode", "standard_b64encode", "decodebytes", "encodebytes"]
}
SAFE_MODULE_FUNCS.update({
    ("binascii", "unhexlify"): binascii.unhexlify, ("binascii", "a2b_hex"): binascii.a2b_hex,
    ("binascii", "hexlify"): binascii.hexlify, ("binascii", "b2a_hex"): binascii.b2a_hex,
    ("binascii", "a2b_base64"): binascii.a2b_base64, ("binascii", "b2a_base64"): binascii.b2a_base64,
    ("zlib", "decompress"): _decompress("zlib"), ("gzip", "decompress"): _decompress("zlib"),
    ("bz2", "decompress"): _decompress("bz2"), ("lzma", "decompress"): _decompress("lzma"),
    ("zlib", "crc32"): zlib.crc32, ("zlib", "adler32"): zlib.adler32,
    ("codecs", "decode"): None, ("codecs", "encode"): None,  # handled specially (codec whitelist)
    ("string", "ascii_letters"): None,
})
SAFE_CODECS = {"rot13", "rot_13", "hex", "hex_codec", "base64", "base64_codec", "utf-8", "utf8", "ascii",
               "latin-1", "latin1", "utf-16", "utf-16-le", "utf-16-be", "zlib", "zlib_codec", "bz2", "bz2_codec"}
SAFE_BUILTINS = {"chr", "ord", "int", "str", "bytes", "bytearray", "len", "hex", "oct", "bin", "abs", "min", "max",
                 "sum", "list", "tuple", "reversed", "sorted", "range", "zip", "enumerate", "round", "pow", "divmod",
                 "bool", "repr", "ascii", "map", "filter", "all", "any", "float", "set", "frozenset", "dict"}
SAFE_STR_METHODS = {"decode", "encode", "join", "replace", "split", "rsplit", "strip", "lstrip", "rstrip", "lower",
                    "upper", "swapcase", "title", "capitalize", "zfill", "center", "ljust", "rjust", "startswith",
                    "endswith", "find", "rfind", "index", "count", "hex", "translate", "maketrans", "isdigit",
                    "isalpha", "isalnum", "isupper", "islower", "splitlines", "partition", "rpartition",
                    "removeprefix", "removesuffix", "casefold", "expandtabs", "fromhex", "to_bytes", "from_bytes",
                    "bit_length", "format"}
MODULES_OK = {"base64", "binascii", "zlib", "gzip", "bz2", "lzma", "codecs", "hashlib", "sys", "os", "random",
              "string", "math", "struct", "time", "socket", "itertools", "functools", "operator", "re", "json",
              "builtins", "marshal", "subprocess", "hmac", "secrets", "requests", "urllib", "Crypto", "cryptography"}


class Env:
    def __init__(self):
        self.module_alias = {}    # name -> module name ("b" -> "base64")
        self.func_alias = {}      # name -> (module, attr) or ("builtins", name)
        self.builtin_alias = {}   # name -> builtin name
        self.constants = {}       # name -> constant value (single module-level assignment)
        self.store_count = {}     # name -> number of stores anywhere
        self.shadowed = set()     # builtin names the program rebinds


def collect_env(tree):
    env = Env()
    for n in ast.walk(tree):
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            env.store_count[n.id] = env.store_count.get(n.id, 0) + 1
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            env.store_count[n.name] = env.store_count.get(n.name, 0) + 1
        elif isinstance(n, ast.arg):
            env.store_count[n.arg] = env.store_count.get(n.arg, 0) + 1
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            for a in n.names:
                nm = (a.asname or a.name).split(".")[0]
                env.store_count[nm] = env.store_count.get(nm, 0) + 1
    for name in env.store_count:
        if hasattr(builtins, name):
            env.shadowed.add(name)
    for st in tree.body:
        if isinstance(st, ast.Import):
            for a in st.names:
                if a.asname and "." not in a.name:
                    env.module_alias[a.asname] = a.name
        elif isinstance(st, ast.ImportFrom) and st.module and st.level == 0:
            for a in st.names:
                env.func_alias[a.asname or a.name] = (st.module, a.name)
        elif isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
            name = st.targets[0].id
            if env.store_count.get(name, 0) != 1:
                continue
            target = resolve_ref(st.value, env)
            if target:
                kind, val = target
                if kind == "module":
                    env.module_alias[name] = val
                elif kind == "builtin":
                    env.builtin_alias[name] = val
                elif kind == "func":
                    env.func_alias[name] = val
                continue
            try:
                v = Folder(env, allow_names=False).ev(st.value)
                if isinstance(v, (str, bytes, int, float, bool)) or v is None:
                    env.constants[name] = v
            except (Unfoldable, Exception):
                pass
    for a in list(env.builtin_alias):
        env.shadowed.discard(env.builtin_alias[a])
    return env


def module_of(node, env):
    """Name of the module an expression refers to, if any."""
    if isinstance(node, ast.Name):
        if node.id in env.module_alias:
            return env.module_alias[node.id]
        if node.id in MODULES_OK and env.store_count.get(node.id, 0) <= 1:
            return node.id
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "__import__"
            and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
        return node.args[0].value
    return None


def resolve_ref(node, env):
    """Is `node` just another name for a module, builtin or module function?"""
    m = module_of(node, env)
    if m and not isinstance(node, ast.Name):
        return ("module", m)
    if isinstance(node, ast.Name):
        if node.id in env.module_alias:
            return ("module", env.module_alias[node.id])
        if m:
            return ("module", m)
        if node.id in env.builtin_alias:
            return ("builtin", env.builtin_alias[node.id])
        if hasattr(builtins, node.id) and node.id not in env.shadowed and not node.id.startswith("_"):
            return ("builtin", node.id)
    if isinstance(node, ast.Attribute):
        m = module_of(node.value, env)
        if m == "builtins" and hasattr(builtins, node.attr):
            return ("builtin", node.attr)
        if m:
            return ("func", (m, node.attr))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr" and len(node.args) == 2:
        if isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
            m = module_of(node.args[0], env)
            if m == "builtins" or (isinstance(node.args[0], ast.Name) and node.args[0].id == "__builtins__"):
                if hasattr(builtins, node.args[1].value):
                    return ("builtin", node.args[1].value)
            elif m:
                return ("func", (m, node.args[1].value))
    return None


class Folder:
    """Evaluate an expression if it only involves constants and whitelisted pure functions."""

    def __init__(self, env, allow_names=False, local=None):
        self.env = env
        self.allow_names = allow_names
        self.local = local or {}

    def ev(self, n):
        return check_size(self._ev(n))

    def _ev(self, n):
        if isinstance(n, ast.Constant):
            return n.value
        if isinstance(n, ast.Name):
            if n.id in self.local:
                return self.local[n.id]
            if self.allow_names and n.id in self.env.constants:
                return self.env.constants[n.id]
            if n.id in ("True", "False", "None"):
                return {"True": True, "False": False, "None": None}[n.id]
            raise Unfoldable
        if isinstance(n, (ast.Tuple, ast.List, ast.Set)):
            vals = [self.ev(e) for e in n.elts]
            return tuple(vals) if isinstance(n, ast.Tuple) else (set(vals) if isinstance(n, ast.Set) else vals)
        if isinstance(n, ast.Dict):
            if any(k is None for k in n.keys):
                raise Unfoldable
            return {self.ev(k): self.ev(v) for k, v in zip(n.keys, n.values)}
        if isinstance(n, ast.BinOp):
            a, b = self.ev(n.left), self.ev(n.right)
            op = type(n.op)
            if op is ast.Pow and (not isinstance(b, int) or abs(b) > 256 or (isinstance(a, int) and a.bit_length() * abs(b) > 4096)):
                raise Unfoldable
            if op in (ast.LShift,) and (not isinstance(b, int) or b > 4096):
                raise Unfoldable
            if op is ast.Mult and isinstance(a, (str, bytes, list, tuple)) and isinstance(b, int) and len(a) * b > MAX_CONST:
                raise Unfoldable
            if op is ast.Mult and isinstance(b, (str, bytes, list, tuple)) and isinstance(a, int) and len(b) * a > MAX_CONST:
                raise Unfoldable
            if op is ast.Mod and isinstance(a, (str, bytes)):
                if "%(" in str(a) or "*" in str(a):
                    raise Unfoldable
            ops = {ast.Add: lambda x, y: x + y, ast.Sub: lambda x, y: x - y, ast.Mult: lambda x, y: x * y,
                   ast.Div: lambda x, y: x / y, ast.FloorDiv: lambda x, y: x // y, ast.Mod: lambda x, y: x % y,
                   ast.Pow: lambda x, y: x ** y, ast.LShift: lambda x, y: x << y, ast.RShift: lambda x, y: x >> y,
                   ast.BitOr: lambda x, y: x | y, ast.BitXor: lambda x, y: x ^ y, ast.BitAnd: lambda x, y: x & y}
            if op not in ops:
                raise Unfoldable
            try:
                return ops[op](a, b)
            except Exception:
                raise Unfoldable
        if isinstance(n, ast.UnaryOp):
            v = self.ev(n.operand)
            try:
                return {ast.Not: lambda x: not x, ast.USub: lambda x: -x, ast.UAdd: lambda x: +x, ast.Invert: lambda x: ~x}[type(n.op)](v)
            except Exception:
                raise Unfoldable
        if isinstance(n, ast.BoolOp):
            if isinstance(n.op, ast.And):
                v = True
                for e in n.values:
                    v = self.ev(e)
                    if not v:
                        return v
                return v
            v = False
            for e in n.values:
                v = self.ev(e)
                if v:
                    return v
            return v
        if isinstance(n, ast.Compare):
            left = self.ev(n.left)
            for op, right in zip(n.ops, n.comparators):
                r = self.ev(right)
                fn = {ast.Eq: lambda x, y: x == y, ast.NotEq: lambda x, y: x != y, ast.Lt: lambda x, y: x < y,
                      ast.LtE: lambda x, y: x <= y, ast.Gt: lambda x, y: x > y, ast.GtE: lambda x, y: x >= y,
                      ast.In: lambda x, y: x in y, ast.NotIn: lambda x, y: x not in y,
                      ast.Is: lambda x, y: x is y, ast.IsNot: lambda x, y: x is not y}[type(op)]
                if isinstance(op, (ast.Is, ast.IsNot)) and not (r is None or isinstance(r, bool)):
                    raise Unfoldable
                try:
                    ok = fn(left, r)
                except Exception:
                    raise Unfoldable
                if not ok:
                    return False
                left = r
            return True
        if isinstance(n, ast.IfExp):
            return self.ev(n.body) if self.ev(n.test) else self.ev(n.orelse)
        if isinstance(n, ast.Subscript):
            v = self.ev(n.value)
            s = n.slice
            if isinstance(s, ast.Slice):
                idx = slice(*(self.ev(x) if x is not None else None for x in (s.lower, s.upper, s.step)))
            else:
                idx = self.ev(s)
            try:
                return v[idx]
            except Exception:
                raise Unfoldable
        if isinstance(n, ast.JoinedStr):
            out = []
            for part in n.values:
                if isinstance(part, ast.Constant):
                    out.append(part.value)
                elif isinstance(part, ast.FormattedValue):
                    v = self.ev(part.value)
                    conv = {115: str, 114: repr, 97: ascii, -1: lambda x: x}[part.conversion]
                    spec = self.ev(part.format_spec) if part.format_spec else ""
                    if not isinstance(v, (str, int, float, bytes)):
                        raise Unfoldable
                    out.append(format(conv(v), spec))
                else:
                    raise Unfoldable
            return "".join(out)
        if isinstance(n, (ast.ListComp, ast.GeneratorExp, ast.SetComp)):
            return self.comprehension(n)
        if isinstance(n, ast.Call):
            return self.call(n)
        raise Unfoldable

    def comprehension(self, n):
        if len(n.generators) != 1 or n.generators[0].is_async:
            raise Unfoldable
        g = n.generators[0]
        it = self.ev(g.iter)
        if isinstance(it, (int, float)) or len(it) > MAX_ITEMS:
            raise Unfoldable
        out = []
        for item in it:
            local = dict(self.local)
            self.bind(g.target, item, local)
            sub = Folder(self.env, self.allow_names, local)
            if all(sub.ev(c) for c in g.ifs):
                out.append(sub.ev(n.elt))
        return set(out) if isinstance(n, ast.SetComp) else out

    def map_filter(self, name, n):
        """map(chr, [...]) / map(lambda x: ..., [...]) / filter(...) on constants."""
        if len(n.args) < 2:
            raise Unfoldable
        f = n.args[0]
        iters = [self.ev(a) for a in n.args[1:]]
        if any(len(it) > MAX_ITEMS for it in iters):
            raise Unfoldable
        if isinstance(f, ast.Lambda):
            params = [a.arg for a in f.args.args]
            if len(params) != len(iters) or f.args.vararg or f.args.kwarg:
                raise Unfoldable

            def call(*vals):
                local = dict(self.local)
                local.update(zip(params, vals))
                return Folder(self.env, self.allow_names, local).ev(f.body)
        else:
            ref = resolve_ref(f, self.env)
            if not ref or ref[0] != "builtin" or ref[1] not in SAFE_BUILTINS or ref[1] in ("map", "filter", "range"):
                raise Unfoldable
            fn = getattr(builtins, ref[1])

            def call(*vals):
                try:
                    return fn(*vals)
                except Exception:
                    raise Unfoldable
        if name == "map":
            return [call(*vals) for vals in zip(*iters)]
        if len(iters) != 1:
            raise Unfoldable
        return [v for v in iters[0] if call(v)]

    def bind(self, target, value, local):
        if isinstance(target, ast.Name):
            local[target.id] = value
        elif isinstance(target, ast.Tuple):
            vals = list(value)
            if len(vals) != len(target.elts):
                raise Unfoldable
            for t, v in zip(target.elts, vals):
                self.bind(t, v, local)
        else:
            raise Unfoldable

    def call(self, n):
        if any(isinstance(a, ast.Starred) for a in n.args) or any(k.arg is None for k in n.keywords):
            raise Unfoldable
        early = resolve_ref(n.func, self.env)
        if early and early[0] == "builtin" and early[1] in ("map", "filter") and not n.keywords:
            return self.map_filter(early[1], n)
        args = [self.ev(a) for a in n.args]
        kwargs = {k.arg: self.ev(k.value) for k in n.keywords}
        f = n.func
        # (lambda x: ...)(args)
        if isinstance(f, ast.Lambda):
            params = [a.arg for a in f.args.args]
            if f.args.vararg or f.args.kwarg or f.args.kwonlyargs or f.args.defaults or kwargs or len(params) != len(args):
                raise Unfoldable
            local = dict(self.local)
            local.update(zip(params, args))
            return Folder(self.env, self.allow_names, local).ev(f.body)
        ref = resolve_ref(f, self.env)
        if ref and ref[0] == "builtin":
            name = ref[1]
            if name not in SAFE_BUILTINS:
                raise Unfoldable
            if name == "range":
                r = range(*args)
                if len(r) > MAX_ITEMS:
                    raise Unfoldable
                return list(r)
            if name in ("map", "filter"):
                return self.map_filter(name, n)
            if name == "pow" and len(args) == 2 and isinstance(args[1], int) and args[1] > 256:
                raise Unfoldable
            try:
                v = getattr(builtins, name)(*args, **kwargs)
            except Exception:
                raise Unfoldable
            if isinstance(v, (reversed, zip, enumerate)):
                v = list(v)
            if isinstance(v, bytearray):
                v = bytes(v)
            return v
        if ref and ref[0] == "func":
            mod, attr = ref[1]
            if (mod, attr) in (("codecs", "decode"), ("codecs", "encode")):
                enc = (args[1] if len(args) > 1 else kwargs.get("encoding", "utf-8"))
                if not isinstance(enc, str) or enc.lower() not in SAFE_CODECS:
                    raise Unfoldable
                try:
                    v = getattr(codecs, attr)(args[0], enc)
                except Exception:
                    raise Unfoldable
                return v
            fn = SAFE_MODULE_FUNCS.get((mod, attr))
            if fn is None:
                raise Unfoldable
            try:
                return fn(*args, **kwargs)
            except Unfoldable:
                raise
            except Exception:
                raise Unfoldable
        # Method on a constant: "abc".upper(), b"..".decode(), bytes.fromhex("..")
        if isinstance(f, ast.Attribute) and f.attr in SAFE_STR_METHODS:
            if isinstance(f.value, ast.Name) and f.value.id in ("bytes", "str", "int", "bytearray") and f.value.id not in self.env.shadowed:
                obj = {"bytes": bytes, "str": str, "int": int, "bytearray": bytes}[f.value.id]
            else:
                obj = self.ev(f.value)
                if not isinstance(obj, (str, bytes, int)):
                    raise Unfoldable
            if f.attr == "format" and isinstance(obj, str) and re.search(r"\{[^}]*[.\[]", obj):
                raise Unfoldable  # attribute access inside format fields
            try:
                v = getattr(obj, f.attr)(*args, **kwargs)
            except Exception:
                raise Unfoldable
            if isinstance(v, bytearray):
                v = bytes(v)
            return v
        raise Unfoldable


def to_ast(v):
    if isinstance(v, (str, bytes, int, float, complex, bool)) or v is None:
        if isinstance(v, (str, bytes)) and len(v) > MAX_CONST:
            raise Unfoldable
        return ast.Constant(v)
    if isinstance(v, list):
        return ast.List([to_ast(x) for x in v], ast.Load())
    if isinstance(v, tuple):
        return ast.Tuple([to_ast(x) for x in v], ast.Load())
    raise Unfoldable


def describe_chain(node, env):
    """Which decoders an exec payload goes through, innermost first: 'base64.b64decode -> zlib.decompress'."""
    steps = []
    n = node
    while isinstance(n, ast.Call) and len(steps) < 12:
        ref = resolve_ref(n.func, env)
        nxt = n.args[0] if n.args else None
        if ref and ref[0] == "func":
            steps.append(f"{ref[1][0]}.{ref[1][1]}")
        elif ref and ref[0] == "builtin":
            steps.append(ref[1])
        elif isinstance(n.func, ast.Attribute):
            if isinstance(n.func.value, (ast.Call, ast.Constant, ast.Subscript, ast.BinOp)):
                steps.append(n.func.attr)          # method on a computed value: x.decode()
                nxt = n.func.value if not (isinstance(n.func.value, ast.Constant) and n.args) else n.args[0]
            else:
                steps.append(dotted(n.func))       # bytes.fromhex(...), codecs.decode(...)
        elif isinstance(n.func, ast.Name):
            steps.append(n.func.id)
        n = nxt
    return " -> ".join(reversed(steps)) or "constant code"


def negate(test):
    """`not test`, written readably."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return test.operand
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        flip = {ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.Is: ast.IsNot, ast.IsNot: ast.Is, ast.In: ast.NotIn, ast.NotIn: ast.In}
        if type(test.ops[0]) in flip:
            return ast.Compare(test.left, [flip[type(test.ops[0])]()], test.comparators)
    if isinstance(test, ast.Constant):
        return ast.Constant(not test.value)
    return ast.UnaryOp(ast.Not(), test)


def simplify_test(test):
    """not not x -> x, not (a == b) -> a != b."""
    while isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        inner = test.operand
        if isinstance(inner, ast.UnaryOp) and isinstance(inner.op, ast.Not):
            test = inner.operand
            continue
        neg = negate(inner)
        if not (isinstance(neg, ast.UnaryOp) and isinstance(neg.op, ast.Not)):
            test = neg
            continue
        break
    return test


def is_pass_only(body):
    return all(isinstance(s, ast.Pass) for s in body)


def ends_flow(st):
    return isinstance(st, (ast.Return, ast.Raise, ast.Continue, ast.Break))


class Cleaner(ast.NodeTransformer):
    def __init__(self, env, stats):
        self.env = env
        self.stats = stats
        self.changed = False
        self.need_imports = set()
        self.no_fold = 0

    def bump(self, key, n=1):
        self.stats[key] = self.stats.get(key, 0) + n
        self.changed = True

    # ---- references -------------------------------------------------------------------------
    def visit_Name(self, node):
        if not isinstance(node.ctx, ast.Load):
            return node
        if node.id in self.env.module_alias:
            mod = self.env.module_alias[node.id]
            if mod != node.id:
                self.need_imports.add(mod)
                self.bump("aliases")
                return ast.copy_location(ast.Name(mod.split(".")[0], ast.Load()), node)
        if node.id in self.env.builtin_alias:
            self.bump("aliases")
            return ast.copy_location(ast.Name(self.env.builtin_alias[node.id], ast.Load()), node)
        if node.id in self.env.func_alias:
            mod, attr = self.env.func_alias[node.id]
            if attr != node.id:
                self.need_imports.add(mod)
                self.bump("aliases")
                return ast.copy_location(ast.Attribute(ast.Name(mod.split(".")[0], ast.Load()), attr, ast.Load()), node)
        return node

    def is_exec(self, node):
        if isinstance(node.func, ast.Name) and node.func.id == "exec":
            return True
        ref = resolve_ref(node.func, self.env)
        return bool(ref and ref == ("builtin", "exec"))

    def visit_Call(self, node):
        if self.is_exec(node):
            node.func = self.visit(node.func)
            self.no_fold += 1
            node.args = [self.visit(a) for a in node.args]
            self.no_fold -= 1
            node.keywords = [self.visit(k) for k in node.keywords]
            return node
        self.generic_visit(node)
        f = node.func
        # __import__('x') -> x
        m = module_of(node, self.env)
        if m and isinstance(f, ast.Name) and f.id == "__import__" and len(node.args) == 1 and re.fullmatch(r"[A-Za-z_][\w.]*", m):
            self.need_imports.add(m)
            self.bump("aliases")
            return ast.copy_location(ast.Name(m.split(".")[0], ast.Load()), node)
        # getattr(x, 'name') -> x.name
        if isinstance(f, ast.Name) and f.id == "getattr" and len(node.args) == 2 and not node.keywords:
            a = node.args[1]
            if isinstance(a, ast.Constant) and isinstance(a.value, str) and a.value.isidentifier() and not keyword.iskeyword(a.value):
                obj = node.args[0]
                if (module_of(obj, self.env) == "builtins" or (isinstance(obj, ast.Name) and obj.id == "__builtins__")) and hasattr(builtins, a.value):
                    self.bump("aliases")
                    return ast.copy_location(ast.Name(a.value, ast.Load()), node)
                self.bump("aliases")
                return ast.copy_location(ast.Attribute(obj, a.value, ast.Load()), node)
        # eval("<constant expression>") -> the expression
        if isinstance(f, ast.Name) and f.id == "eval" and node.args and len(node.args) <= 3:
            try:
                code = Folder(self.env, allow_names=True).ev(node.args[0])
                if isinstance(code, bytes):
                    code = code.decode()
                if isinstance(code, str):
                    expr = ast.parse(code.strip(), mode="eval").body
                    self.bump("layers")
                    self.stats.setdefault("layer_chain", []).append("eval")
                    return ast.copy_location(expr, node)
            except Exception:
                pass
        # (lambda: expr)()  /  (lambda a: expr)(pure_arg)
        if isinstance(f, ast.Lambda) and not node.keywords:
            params = [a.arg for a in f.args.args]
            if not (f.args.vararg or f.args.kwarg or f.args.kwonlyargs or f.args.defaults) and len(params) == len(node.args):
                if all(isinstance(a, (ast.Constant, ast.Name)) for a in node.args):
                    sub = dict(zip(params, node.args))
                    body = Substitute(sub).visit(copy_tree(f.body))
                    self.bump("lambdas")
                    return body
        return self.fold(node)

    # ---- constant folding -------------------------------------------------------------------
    def fold(self, node):
        if isinstance(node, ast.Constant) or self.no_fold:
            return node
        try:
            v = Folder(self.env, allow_names=False).ev(node)
        except (Unfoldable, RecursionError, MemoryError, ValueError, TypeError, OverflowError):
            # Values built from obfuscated single-assignment constants, e.g. chr(IIl)+chr(lI1).
            try:
                v = Folder(self.env, allow_names=True).ev(node)
                if not isinstance(v, (str, bytes)):
                    return node
            except Exception:
                return node
        except Exception:
            return node
        if isinstance(v, (set, frozenset, dict)) or callable(v):
            return node
        try:
            new = to_ast(v)
        except Unfoldable:
            return node
        if ast.dump(new) == ast.dump(node):
            return node
        self.bump("folded")
        return ast.copy_location(new, node)

    def visit_BinOp(self, node):
        self.generic_visit(node)
        return self.fold(node)

    def visit_UnaryOp(self, node):
        self.generic_visit(node)
        return self.fold(node)

    def visit_Subscript(self, node):
        self.generic_visit(node)
        if isinstance(node.ctx, ast.Load):
            # globals()['x'] / vars()['x'] -> x
            if (isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name) and node.value.func.id in ("globals", "vars", "locals")
                    and not node.value.args and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str) and node.slice.value.isidentifier()):
                self.bump("aliases")
                return ast.copy_location(ast.Name(node.slice.value, ast.Load()), node)
            return self.fold(node)
        return node

    def visit_JoinedStr(self, node):
        self.generic_visit(node)
        return self.fold(node)

    def visit_Compare(self, node):
        self.generic_visit(node)
        return self.fold(node)

    def visit_BoolOp(self, node):
        self.generic_visit(node)
        return self.fold(node)

    def visit_IfExp(self, node):
        self.generic_visit(node)
        try:
            t = Folder(self.env).ev(node.test)
            self.bump("opaque")
            return node.body if t else node.orelse
        except Exception:
            return self.fold(node)

    def visit_ListComp(self, node):
        self.generic_visit(node)
        return self.fold(node)

    visit_GeneratorExp = visit_ListComp

    # ---- statements ---------------------------------------------------------------------------
    def visit_If(self, node):
        self.generic_visit(node)
        try:
            t = Folder(self.env).ev(node.test)
            self.bump("opaque")
            return (node.body if t else node.orelse) or None
        except Exception:
            pass
        node.test = simplify_test(node.test)
        if is_pass_only(node.body) and node.orelse:
            self.bump("ifs")
            return ast.copy_location(ast.If(test=simplify_test(negate(node.test)), body=node.orelse, orelse=[]), node)
        if node.orelse and is_pass_only(node.orelse):
            node.orelse = []
            self.bump("ifs")
        # `if not x: A else: B` reads better as `if x: B else: A`
        if (isinstance(node.test, ast.UnaryOp) and isinstance(node.test.op, ast.Not) and node.orelse
                and not (len(node.orelse) == 1 and isinstance(node.orelse[0], ast.If))):
            self.bump("ifs")
            return ast.copy_location(ast.If(test=node.test.operand, body=node.orelse, orelse=node.body), node)
        return node

    def visit_While(self, node):
        self.generic_visit(node)
        try:
            if not Folder(self.env).ev(node.test):
                self.bump("opaque")
                return node.orelse or None
        except Exception:
            pass
        node.test = simplify_test(node.test)
        return node

    def visit_Assign(self, node):
        self.generic_visit(node)
        # f = lambda a: expr  ->  def f(a): return expr
        if (len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.Lambda)):
            lam = node.value
            fn = ast.FunctionDef(name=node.targets[0].id, args=lam.args, body=[ast.Return(lam.body)], decorator_list=[], returns=None, type_comment=None)
            if sys.version_info >= (3, 12):
                fn.type_params = []
            self.bump("lambdas")
            return ast.copy_location(fn, node)
        # x = x
        if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.Name) and node.targets[0].id == node.value.id:
            self.bump("noops")
            return None
        return node

    def visit_Expr(self, node):
        self.generic_visit(node)
        v = node.value
        # exec(<constant code>) -> the code itself
        if isinstance(v, ast.Call) and isinstance(v.func, ast.Name) and v.func.id in ("exec",) and v.args and len(v.args) <= 3:
            payload = v.args[0]
            if (isinstance(payload, ast.Call) and isinstance(payload.func, ast.Name) and payload.func.id == "compile" and payload.args):
                payload = payload.args[0]
            chain = describe_chain(payload, self.env)
            try:
                code = Folder(self.env, allow_names=True).ev(payload)
            except Exception:
                code = None
            if isinstance(code, bytes):
                try:
                    code = code.decode("utf-8")
                except UnicodeDecodeError:
                    code = None
            if isinstance(code, str):
                try:
                    inner = ast.parse(code)
                except SyntaxError:
                    return node
                self.bump("layers")
                self.stats.setdefault("layer_chain", []).append(chain)
                note = ast.Expr(ast.Constant(f"{NOTE}unwrapped an exec() layer ({chain})"))
                return [note] + inner.body
        if isinstance(v, ast.Call) and isinstance(v.func, ast.Attribute) and v.func.attr == "loads" and module_of(v.func.value, self.env) == "marshal":
            self.stats.setdefault("warnings", []).append("Contains marshalled bytecode (marshal.loads); that can't be turned back into source here. Try a decompiler such as pycdc or decompyle3.")
        if isinstance(v, ast.Constant) and not (isinstance(v.value, str) and v.value.startswith(NOTE)) and not isinstance(v.value, str):
            self.bump("noops")
            return None
        return node

    def generic_visit(self, node):
        super().generic_visit(node)
        # Drop statements that can never run (after return/raise/break/continue).
        for field in ("body", "orelse", "finalbody"):
            stmts = getattr(node, field, None)
            if isinstance(stmts, list) and stmts and isinstance(stmts[0], ast.stmt):
                for i, st in enumerate(stmts):
                    if ends_flow(st) and i + 1 < len(stmts):
                        del stmts[i + 1:]
                        self.bump("dead")
                        break
                if not stmts and field == "body":
                    stmts.append(ast.Pass())
        return node


def copy_tree(n):
    return ast.parse(ast.unparse(n), mode="eval").body if isinstance(n, ast.expr) else n


class Substitute(ast.NodeTransformer):
    def __init__(self, mapping):
        self.mapping = mapping

    def visit_Name(self, node):
        if isinstance(node.ctx, ast.Load) and node.id in self.mapping:
            return copy_tree(self.mapping[node.id])
        return node


def remove_dead_aliases(tree, env, stats):
    """Drop module-level alias/constant assignments that no longer have any reader."""
    loads = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
            loads[n.id] = loads.get(n.id, 0) + 1
        elif isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value.isidentifier():
            loads[n.value] = loads.get(n.value, 0) + 1
        elif isinstance(n, ast.keyword) and n.arg:
            pass
    keep = []
    for st in tree.body:
        if (isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name)):
            name = st.targets[0].id
            removable = name in env.module_alias or name in env.builtin_alias or name in env.func_alias
            if removable and not loads.get(name) and resolve_ref(st.value, env):
                stats["aliases_removed"] = stats.get("aliases_removed", 0) + 1
                continue
        keep.append(st)
    tree.body = keep


def add_imports(tree, mods):
    used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
    mods = {m for m in mods if m.split(".")[0] in used}
    present = set()
    for st in tree.body:
        if isinstance(st, ast.Import):
            present.update((a.asname or a.name).split(".")[0] for a in st.names)
    new = [ast.Import([ast.alias(m)]) for m in sorted(mods) if m.split(".")[0] not in present and m != "builtins"]
    i = 0
    while i < len(tree.body) and isinstance(tree.body[i], (ast.Import, ast.ImportFrom)):
        i += 1
    tree.body[i:i] = new


# ---- renaming ----------------------------------------------------------------------------------

def obfuscated(name):
    if name.startswith("__") and name.endswith("__") and name.strip("_"):
        return False
    core = name.strip("_")
    if not core:
        return len(name) >= 2
    if re.fullmatch(r"[Il1|]+", core) and len(core) >= 3:
        return True
    if re.fullmatch(r"[O0Q]+", core) and len(core) >= 3:
        return True
    if re.fullmatch(r"[Il1O0]+", core) and len(core) >= 4:
        return True
    if re.fullmatch(r"_?0x[0-9a-fA-F]{3,}", name):
        return True
    if re.fullmatch(r"[A-Za-z0-9]{10,}", core):
        # random-looking: many case flips, few vowels, digits mixed in
        flips = sum(1 for a, b in zip(core, core[1:]) if a.isupper() != b.isupper() and a.isalpha() and b.isalpha())
        vowels = sum(c in "aeiouAEIOU" for c in core) / len(core)
        if flips >= len(core) // 3 and vowels < 0.25:
            return True
    return False


HASH_FUNCS = {"md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_256", "sha3_512", "blake2b", "blake2s", "new"}
CIPHERS = {"AES", "DES", "DES3", "ARC4", "ChaCha20", "Salsa20", "Blowfish", "Fernet", "XOR", "RSA", "PKCS1_OAEP"}


def dotted(n):
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        d = dotted(n.value)
        return f"{d}.{n.attr}" if d else n.attr
    return ""


def call_name(n):
    return dotted(n.func) if isinstance(n, ast.Call) else ""


def guess_from_value(v):
    """Name for a variable from the expression assigned to it."""
    if isinstance(v, ast.Await):
        v = v.value
    if isinstance(v, ast.Call):
        name = call_name(v)
        last = name.split(".")[-1]
        src = ast.unparse(v)
        if last == "input" or re.search(r"\binput\(|stdin\.read|readline\(|argv", src) and last in ("input", "strip", "rstrip", "lstrip", "split", "readline", "read", "encode", "lower", "upper", "decode"):
            return "user_input"
        if last == "open":
            return "file"
        if last in ("read", "readlines"):
            return "content"
        if name.startswith("hashlib.") and last in HASH_FUNCS:
            return "hasher"
        if last in ("hexdigest", "digest"):
            return "digest"
        if last == "new" and any(c in name for c in CIPHERS):
            return "cipher"
        if last == "encrypt":
            return "ciphertext"
        if last == "decrypt":
            return "plaintext"
        if "decode" in last and ("b64" in last or "b32" in last or "base64" in name):
            return "decoded"
        if "encode" in last and ("b64" in last or "base64" in name):
            return "encoded"
        if last in ("unhexlify", "fromhex", "a2b_hex"):
            return "data"
        if last in ("len",):
            return "length"
        if last in ("socket", "create_connection"):
            return "sock"
        if last in ("recv", "recvline", "recvuntil"):
            return "response"
        if last in ("get", "post") and "requests" in name:
            return "response"
        if last in ("randint", "random", "choice", "getrandbits", "randrange"):
            return "rand"
        if last in ("int",):
            return "number"
        if last in ("join",) or last == "str":
            return "text"
        if last in ("bytes", "bytearray"):
            return "data"
        if last in ("list", "sorted"):
            return "items"
        if last in ("dict",):
            return "mapping"
        if last == "time":
            return "timestamp"
        if last[:1].isupper() and not obfuscated(last):
            return last[0].lower() + last[1:]  # SomeClass() -> someClass instance
    if isinstance(v, ast.Constant):
        if isinstance(v.value, str):
            return "flag" if re.search(r"\w{2,}\{.*\}", v.value) else "text"
        if isinstance(v.value, bytes):
            return "data"
        if isinstance(v.value, bool):
            return "flag_ok" if False else "done"
        if isinstance(v.value, int):
            return "count" if v.value == 0 else "num"
        if isinstance(v.value, float):
            return "value"
    if isinstance(v, ast.List):
        if not v.elts:
            return "result"
        if all(isinstance(e, ast.Constant) and isinstance(e.value, int) for e in v.elts):
            return "values"
        return "items"
    if isinstance(v, ast.Dict):
        return "mapping"
    if isinstance(v, (ast.ListComp, ast.GeneratorExp)):
        return "items"
    if isinstance(v, ast.DictComp):
        return "mapping"
    if isinstance(v, ast.Compare):
        return "is_ok"
    if isinstance(v, ast.BinOp) and isinstance(v.op, ast.BitXor):
        return "xored"
    if isinstance(v, ast.Subscript) and dotted(v.value).endswith("argv"):
        return "arg"
    if isinstance(v, ast.Attribute) and v.attr == "argv":
        return "args"
    return None


class Facts(ast.NodeVisitor):
    """Gather what each name is (function, parameter, variable...) and how it is used."""

    def __init__(self):
        self.kind = {}       # name -> first kind seen
        self.values = {}     # name -> list of assigned expressions
        self.loop_iters = {} # name -> iter expression when used as a for target
        self.funcs = {}      # name -> FunctionDef
        self.attrs = set()   # self.<attr> names
        self.param_of = {}   # param name -> function name
        self.uses = {}       # name -> set of usage hints
        self.loop_depth = {} # loop var -> nesting depth
        self.depth = 0
        self.entry = set()   # functions called from `if __name__ == "__main__"` / module end
        self.call_args = {}  # var name -> [(function, position)] where it is passed
        self.param_attr = {} # constructor param -> the self.<attr> it is stored in
        self.classes = {}
        self.defaults = {}   # param -> default value node

    def note_kind(self, name, kind):
        self.kind.setdefault(name, kind)

    def hint(self, name, h):
        self.uses.setdefault(name, set()).add(h)

    def visit_FunctionDef(self, node):
        self.note_kind(node.name, "function")
        self.funcs.setdefault(node.name, node)
        for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
            if a.arg not in ("self", "cls"):
                self.note_kind(a.arg, "param")
                self.param_of.setdefault(a.arg, node.name)
        pos = node.args.posonlyargs + node.args.args
        for a, d in zip(pos[len(pos) - len(node.args.defaults):], node.args.defaults):
            self.defaults.setdefault(a.arg, d)
        for a, d in zip(node.args.kwonlyargs, node.args.kw_defaults):
            if d is not None:
                self.defaults.setdefault(a.arg, d)
        for a in (node.args.vararg, node.args.kwarg):
            if a:
                self.note_kind(a.arg, "param")
        self.generic_visit(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node):
        self.note_kind(node.name, "class")
        self.classes.setdefault(node.name, node)
        self.generic_visit(node)

    def visit_Assign(self, node):
        for t in node.targets:
            if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self" and isinstance(node.value, ast.Name):
                self.param_attr.setdefault(node.value.id, t.attr)
            for n in ast.walk(t):
                if isinstance(n, ast.Name):
                    self.note_kind(n.id, "variable")
                    self.values.setdefault(n.id, []).append(node.value)
                elif isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "self":
                    self.attrs.add(n.attr)
                    self.values.setdefault("self." + n.attr, []).append(node.value)
        self.generic_visit(node)

    def visit_AugAssign(self, node):
        if isinstance(node.target, ast.Name):
            self.note_kind(node.target.id, "variable")
            if isinstance(node.op, ast.Add):
                self.hint(node.target.id, "accumulates")
        self.generic_visit(node)

    def visit_For(self, node):
        if isinstance(node.iter, ast.Name):
            self.hint(node.iter.id, "iterated")
        self.depth += 1
        for n in ast.walk(node.target):
            if isinstance(n, ast.Name):
                self.note_kind(n.id, "loopvar")
                self.loop_iters.setdefault(n.id, (node.iter, node.target))
                self.loop_depth.setdefault(n.id, self.depth)
        self.generic_visit(node)
        self.depth -= 1

    def visit_comprehension(self, node):
        for n in ast.walk(node.target):
            if isinstance(n, ast.Name):
                self.note_kind(n.id, "loopvar")
                self.loop_iters.setdefault(n.id, (node.iter, node.target))
                self.loop_depth.setdefault(n.id, 1)
        self.generic_visit(node)

    def visit_ExceptHandler(self, node):
        if node.name:
            self.note_kind(node.name, "error")
        self.generic_visit(node)

    def visit_Call(self, node):
        f = node.func
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
            if f.attr in ("append", "extend", "insert"):
                self.hint(f.value.id, "list")
            if f.attr == "encode":
                self.hint(f.value.id, "text")
            if f.attr in ("decode", "hex"):
                self.hint(f.value.id, "bytes")
        if isinstance(f, ast.Name) and f.id in ("enumerate", "iter", "reversed", "zip") and node.args and isinstance(node.args[0], ast.Name):
            self.hint(node.args[0].id, "iterated")
        name = call_name(node)
        for i, a in enumerate(node.args):
            if isinstance(a, ast.Name) and isinstance(node.func, ast.Name):
                self.call_args.setdefault(a.id, []).append((node.func.id, i))
            if isinstance(a, ast.Name):
                if name.split(".")[-1] == "new" and any(c in name for c in CIPHERS) and i == 0:
                    self.hint(a.id, "key")
                if name.split(".")[-1] in ("encrypt",):
                    self.hint(a.id, "plaintext")
                if name.split(".")[-1] in ("decrypt",):
                    self.hint(a.id, "ciphertext")
                if name in ("ord",):
                    self.hint(a.id, "char")
                if name in ("range",):
                    self.hint(a.id, "count")
                if name in ("len",):
                    self.hint(a.id, "sized")
        self.generic_visit(node)

    def visit_BinOp(self, node):
        for side in (node.left, node.right):
            if isinstance(side, ast.Name):
                if isinstance(node.op, ast.Mult):
                    self.hint(side.id, "factor")
                if isinstance(node.op, (ast.Add, ast.Sub, ast.FloorDiv, ast.Div, ast.Mod, ast.Pow)):
                    self.hint(side.id, "number")
        if isinstance(node.op, ast.BitXor):
            for side in (node.left, node.right):
                if isinstance(side, ast.Subscript) and isinstance(side.value, ast.Name):
                    self.hint(side.value.id, "xor-operand")
                elif isinstance(side, ast.Name):
                    self.hint(side.id, "xor-operand")
        self.generic_visit(node)

    def visit_Subscript(self, node):
        tgt = node.value
        sl = node.slice
        if isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name) and tgt.value.id == "self":
            if (isinstance(sl, ast.BinOp) and isinstance(sl.op, ast.Mod) and isinstance(sl.right, ast.Call) and call_name(sl.right) == "len"
                    and sl.right.args and isinstance(sl.right.args[0], ast.Attribute) and sl.right.args[0].attr == tgt.attr):
                self.hint("self." + tgt.attr, "key")
        if isinstance(sl, ast.Name):
            self.hint(sl.id, "index")
        if isinstance(node.value, ast.Name):
            self.hint(node.value.id, "indexed")
            sl = node.slice
            # key[i % len(key)]: a repeating key
            if (isinstance(sl, ast.BinOp) and isinstance(sl.op, ast.Mod) and isinstance(sl.right, ast.Call)
                    and call_name(sl.right) == "len" and sl.right.args and isinstance(sl.right.args[0], ast.Name)
                    and sl.right.args[0].id == node.value.id):
                self.hint(node.value.id, "key")
        self.generic_visit(node)

    def visit_Compare(self, node):
        if len(node.ops) == 1 and isinstance(node.ops[0], (ast.Lt, ast.LtE, ast.Gt, ast.GtE)):
            for a, b in ((node.left, node.comparators[0]), (node.comparators[0], node.left)):
                if isinstance(a, ast.Name) and isinstance(b, ast.Constant) and isinstance(b.value, int):
                    self.hint(a.id, "number")
        if len(node.ops) == 1 and isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            l, r = node.left, node.comparators[0]
            for a, b in ((l, r), (r, l)):
                if isinstance(a, ast.Name) and not isinstance(b, ast.Constant):
                    self.hint(a.id, "compared")
        self.generic_visit(node)

    def visit_If(self, node):
        t = node.test
        if (isinstance(t, ast.Compare) and isinstance(t.left, ast.Name) and t.left.id == "__name__"
                and isinstance(t.comparators[0], ast.Constant) and t.comparators[0].value == "__main__"):
            for st in node.body:
                if isinstance(st, ast.Expr) and isinstance(st.value, ast.Call) and isinstance(st.value.func, ast.Name):
                    self.entry.add(st.value.func.id)
        self.generic_visit(node)


def function_role(fn, facts):
    if fn.name in facts.entry:
        return "main"
    if fn.name in ("__init__", "__str__", "__repr__", "__call__"):
        return fn.name
    src = ast.unparse(fn)
    calls = {call_name(n).split(".")[-1] for n in ast.walk(fn) if isinstance(n, ast.Call)}
    has_xor = any(isinstance(n, ast.BinOp) and isinstance(n.op, ast.BitXor) for n in ast.walk(fn))
    returns = [n.value for n in ast.walk(fn) if isinstance(n, ast.Return) and n.value is not None]
    if "input" in calls or "readline" in calls:
        if any(isinstance(n, ast.Compare) for n in ast.walk(fn)) and "print" in calls:
            return "main" if "main" not in facts.kind else "run"
        return "read_input"
    if "hexdigest" in calls or "digest" in calls or re.search(r"hashlib\.", src):
        return "hash_data"
    if "encrypt" in calls:
        return "encrypt"
    if "decrypt" in calls:
        return "decrypt"
    if has_xor:
        return "xor_data"
    if any(c in calls for c in ("b64encode", "b32encode", "hexlify")):
        return "encode"
    if any(c in calls for c in ("b64decode", "b32decode", "unhexlify", "fromhex")):
        return "decode"
    if returns and all(isinstance(r, (ast.Compare, ast.BoolOp)) or (isinstance(r, ast.Constant) and isinstance(r.value, bool)) for r in returns):
        return "check"
    if returns and any(isinstance(r, ast.Call) and call_name(r) == "chr" for r in returns):
        return "shift_char" if "ord" in calls else "to_char"
    if returns and all(isinstance(r, ast.Call) and call_name(r).endswith("join") or isinstance(r, ast.Name) for r in returns) and "join" in calls:
        return "build_string"
    if returns and any(isinstance(r, ast.JoinedStr) or (isinstance(r, ast.Call) and call_name(r).endswith("format")) for r in returns):
        return "describe"
    if any(isinstance(n, ast.Call) and call_name(n) == fn.name for n in ast.walk(fn)):
        return "recurse"
    if returns and all(isinstance(r, (ast.ListComp, ast.List)) for r in returns):
        return "build_list"
    if any(isinstance(n, ast.FunctionDef) for n in fn.body):
        return "make_func"
    if "print" in calls and not returns:
        return "show"
    if fn.args.args and fn.args.args[0].arg == "self":
        return "method"
    return "func"


def choose_name(name, facts, kind_override=None, param_names=None, attr_names=None, class_names=None):
    kind = kind_override or facts.kind.get(name, "variable")
    hints = facts.uses.get(name, set())
    if kind == "function":
        fn = facts.funcs.get(name)
        return function_role(fn, facts) if fn else "func"
    if kind == "class":
        roles = set()
        for fname, fn in facts.funcs.items():
            pass
        cls = facts.classes.get(name)
        if cls is not None:
            methods = [n for n in cls.body if isinstance(n, ast.FunctionDef)]
            roles = {function_role(m, facts) for m in methods}
            src = ast.unparse(cls)
            if roles & {"encrypt", "decrypt", "shift_char", "xor_data"} or "ord(" in src and "chr(" in src:
                return "Cipher"
            if roles & {"hash_data"}:
                return "Hasher"
            if roles & {"check"}:
                return "Checker"
        return "Thing"
    if kind == "attr":
        if "key" in facts.uses.get("self." + name, set()):
            return "key"
        vals = facts.values.get("self." + name, [])
        for v in vals:
            g = guess_from_value(v)
            if g:
                return g
        return "attr"
    if kind == "loopvar":
        it, target = facts.loop_iters.get(name, (None, None))
        if isinstance(target, ast.Tuple) and it is not None and call_name(it).endswith("enumerate"):
            return "i" if target.elts and isinstance(target.elts[0], ast.Name) and target.elts[0].id == name else "item"
        if isinstance(target, ast.Tuple) and it is not None and ".items()" in ast.unparse(it):
            return "key" if target.elts and isinstance(target.elts[0], ast.Name) and target.elts[0].id == name else "value"
        if it is not None and call_name(it) == "range":
            return "i"
        if it is not None and (isinstance(it, ast.Constant) and isinstance(it.value, str) or "text" in facts.uses.get(dotted(it), set())):
            return "ch"
        if "char" in hints:
            return "ch"
        return "item"
    if kind == "param":
        if attr_names and name in facts.param_attr and attr_names.get(facts.param_attr[name]):
            return attr_names[facts.param_attr[name]]
        if "key" in facts.uses.get("self." + facts.param_attr.get(name, name), set()):
            return "key"
        if "key" in hints:
            return "key"
        d = facts.defaults.get(name)
        if isinstance(d, ast.Constant) and isinstance(d.value, str):
            return "label"
        if any(isinstance(v, ast.Dict) for v in facts.values.get(name, [])):
            return "cache"
        if "xor-operand" in hints or ("indexed" in hints and "sized" in hints) or "iterated" in hints:
            return "text" if "text" in hints else "data"
        if "plaintext" in hints:
            return "plaintext"
        if "ciphertext" in hints:
            return "ciphertext"
        if "count" in hints:
            return "n"
        if "factor" in hints and "number" not in hints and "indexed" not in hints:
            return "factor"
        if "number" in hints and not ({"text", "indexed", "iterated", "char"} & hints):
            return "n"
        if "text" in hints or "char" in hints:
            return "text"
        if "xor-operand" in hints and "indexed" in hints:
            return "data"
        if "bytes" in hints:
            return "data"
        if "indexed" in hints or "sized" in hints:
            return "values"
        return "arg"
    if kind == "error":
        return "err"
    if kind == "import":
        return None
    if "key" in hints and kind != "variable":
        return "key"
    strong = {"user_input", "file", "content", "hasher", "digest", "cipher", "ciphertext", "plaintext", "decoded",
              "encoded", "sock", "response", "rand", "timestamp", "flag", "args", "arg", "length"}
    for v in facts.values.get(name, []):
        g = guess_from_value(v)
        if g in strong:
            return g
    if "key" in hints:
        return "key"
    if param_names:
        # Passed to a function whose parameter has a meaningful name: borrow it.
        names = {param_names.get(c) for c in facts.call_args.get(name, [])} - {None, "arg", "values", "text_2"}
        if len(names) == 1:
            return names.pop()
    if "compared" in hints and facts.values.get(name) and all(isinstance(v, ast.Constant) or isinstance(v, (ast.List, ast.Tuple)) or (isinstance(v, ast.Call) and call_name(v) in ("bytes", "bytes.fromhex")) for v in facts.values[name]):
        return "expected"
    vals = facts.values.get(name, [])
    if vals and all(isinstance(v, ast.Constant) and v.value == 0 for v in vals[:1]):
        if "index" in hints:
            return "i"
        if "accumulates" in hints:
            return "total"
    for v in vals:
        callee = v.func.id if isinstance(v, ast.Call) and isinstance(v.func, ast.Name) else (
            v.func.attr if isinstance(v, ast.Call) and isinstance(v.func, ast.Attribute) else None)
        if callee in facts.funcs and callee not in facts.classes:
            role = function_role(facts.funcs[callee], facts)
            return {"make_func": "func_obj", "check": "is_ok", "xor_data": "xored", "hash_data": "digest",
                    "encrypt": "ciphertext", "decrypt": "plaintext", "build_list": "items", "build_string": "text",
                    "read_input": "user_input", "describe": "description", "encode": "encoded", "decode": "decoded",
                    "shift_char": "ch"}.get(role, "result")
        if isinstance(v, ast.Call) and isinstance(v.func, ast.Name) and v.func.id in facts.classes and class_names:
            return class_names.get(v.func.id, "obj").lower()
        if isinstance(v, ast.ListComp) and isinstance(v.elt, ast.Call) and call_name(v.elt) in ("int", "float"):
            return "numbers"
    for v in vals:
        g = guess_from_value(v)
        if g:
            if g in ("result", "items") and "accumulates" in hints:
                return "result"
            return g
    if "list" in hints:
        return "result"
    if "accumulates" in hints:
        return "total"
    if any(isinstance(v, ast.Call) for v in vals):
        return "result"
    return "var"


def rename(tree, stats):
    facts = Facts()
    facts.visit(tree)
    for st in reversed(tree.body):
        if isinstance(st, ast.Expr) and isinstance(st.value, ast.Call) and isinstance(st.value.func, ast.Name) and not st.value.args:
            facts.entry.add(st.value.func.id)
            break
    all_names = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Name):
            all_names.add(n.id)
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            all_names.add(n.name)
        elif isinstance(n, ast.arg):
            all_names.add(n.arg)
        elif isinstance(n, ast.Attribute):
            all_names.add(n.attr)
        elif isinstance(n, ast.alias):
            all_names.add((n.asname or n.name).split(".")[0])

    import_alias = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.alias) and n.asname and obfuscated(n.asname):
            import_alias[n.asname] = n.name.split(".")[-1]

    candidates = []
    for name in sorted(all_names):
        if name in import_alias:
            continue
        if name in ("self", "cls") or hasattr(builtins, name) or keyword.iskeyword(name):
            continue
        defined_here = name in facts.kind or name in facts.attrs
        if not defined_here:
            continue
        if obfuscated(name) or (RENAME_ALL and (len(name) <= 2 or name in facts.kind)):
            candidates.append(name)

    taken = {n for n in all_names if n not in candidates and n not in import_alias} | set(dir(builtins)) | set(keyword.kwlist)
    mapping = {}
    for old, new in import_alias.items():
        base = new
        k = 2
        while new in taken:
            new = f"{base}_{k}"
            k += 1
        mapping[old] = new
        taken.add(new)

    # Order: functions, classes first (their names inform the rest), then the rest by first use.
    def rank(n):
        k = facts.kind.get(n, "")
        if not k and n in facts.attrs:
            return 2
        return {"function": 0, "class": 1, "param": 3}.get(k, 4)
    order = sorted(candidates, key=lambda n: (rank(n), n))
    attr_names, class_names = {}, {}
    counters = ["i", "j", "k", "idx", "n2"]
    # Module-level names assigned once to a literal are constants: name them in UPPER_CASE.
    store_total = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            store_total[n.id] = store_total.get(n.id, 0) + 1
    module_consts = set()
    for st in tree.body:
        if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
            nm = st.targets[0].id
            if store_total.get(nm) == 1 and isinstance(st.value, (ast.Constant, ast.List, ast.Tuple)) and all(
                    isinstance(e, ast.Constant) for e in ([st.value] if isinstance(st.value, ast.Constant) else st.value.elts)):
                module_consts.add(nm)
    # (function, position) -> chosen parameter name, filled in as functions/params get names.
    param_names = {}
    positions = {}
    for fname, fn in facts.funcs.items():
        args = [a.arg for a in fn.args.posonlyargs + fn.args.args]
        if args and args[0] in ("self", "cls"):
            args = args[1:]
        for i, a in enumerate(args):
            positions[a] = (fname, i)
    for old in order:
        kind = facts.kind.get(old)
        if kind is None and old in facts.attrs:
            kind = "attr"
        is_attr = old in facts.attrs and old not in facts.kind
        base = choose_name(old, facts, "attr" if is_attr else None, param_names, attr_names, class_names) or "var"
        if old in module_consts and kind == "variable":
            base = base.upper()
        new = base
        if base == "i":
            for c in counters:
                if c not in taken:
                    new = c
                    break
        k = 2
        while new in taken:
            new = f"{base}_{k}"
            k += 1
        mapping[old] = new
        taken.add(new)
        if old in positions:
            param_names[positions[old]] = base
        if is_attr:
            attr_names[old] = new
        if facts.kind.get(old) == "class":
            class_names[old] = new

    class Renamer(ast.NodeTransformer):
        def visit_Name(self, node):
            node.id = mapping.get(node.id, node.id)
            return node

        def visit_arg(self, node):
            node.arg = mapping.get(node.arg, node.arg)
            self.generic_visit(node)
            return node

        def visit_FunctionDef(self, node):
            node.name = mapping.get(node.name, node.name)
            self.generic_visit(node)
            return node

        visit_AsyncFunctionDef = visit_FunctionDef

        def visit_ClassDef(self, node):
            node.name = mapping.get(node.name, node.name)
            self.generic_visit(node)
            return node

        def visit_Attribute(self, node):
            self.generic_visit(node)
            if node.attr in mapping and (node.attr in facts.attrs or node.attr in facts.kind):
                node.attr = mapping[node.attr]
            return node

        def visit_keyword(self, node):
            self.generic_visit(node)
            if node.arg in mapping:
                node.arg = mapping[node.arg]
            return node

        def visit_Global(self, node):
            node.names = [mapping.get(n, n) for n in node.names]
            return node

        visit_Nonlocal = visit_Global

        def visit_ExceptHandler(self, node):
            if node.name:
                node.name = mapping.get(node.name, node.name)
            self.generic_visit(node)
            return node

        def visit_alias(self, node):
            if node.asname in mapping:
                node.asname = None if mapping[node.asname] == node.name.split(".")[-1] and "." not in node.name else mapping[node.asname]
            return node

        def visit_Constant(self, node):
            if isinstance(node.value, str) and node.value in mapping and obfuscated(node.value):
                node.value = mapping[node.value]
            return node

    Renamer().visit(tree)
    kinds = {old: (facts.kind.get(old) or ("attribute" if old in facts.attrs else "import")) for old in mapping}
    stats["renamed"] = len(mapping)
    return [(old, new, kinds[old]) for old, new in mapping.items()]


# ---- annotations -------------------------------------------------------------------------------

class Annotator(ast.NodeTransformer):
    """Insert '# ...' notes (as marker strings) before statements that do interesting things."""

    def __init__(self):
        self.summary = set()

    def notes_for(self, st):
        out = []
        calls = [n for n in ast.walk(st) if isinstance(n, ast.Call)]
        names = [call_name(c) for c in calls]
        for nm in names:
            last = nm.split(".")[-1]
            if nm.startswith("hashlib.") and last in HASH_FUNCS:
                out.append(f"hashing: {nm}()")
                self.summary.add(f"hashes data with {nm}()")
            if last == "new" and any(c in nm for c in CIPHERS):
                out.append(f"encryption: {nm}()")
                self.summary.add(f"uses {nm.split('.new')[0]} encryption")
            if last in ("seed",) and "random" in nm:
                out.append("random number generator is seeded: its output is predictable")
                self.summary.add("seeds the random generator (outputs are reproducible)")
            if last in ("input", "readline") or nm.endswith("stdin.read"):
                self.summary.add("reads input from the user")
            if nm in ("pow",):
                for c in calls:
                    if call_name(c) == "pow" and len(c.args) == 3:
                        out.append("modular exponentiation (RSA-style math)")
                        self.summary.add("does modular exponentiation (RSA-style)")
                        break
            if last in ("connect", "socket", "create_connection", "remote"):
                self.summary.add("opens a network connection")
            if last in ("system", "popen", "run", "check_output") and ("os" in nm or "subprocess" in nm):
                out.append("runs a shell command")
                self.summary.add("runs shell commands")
        if any(isinstance(n, ast.BinOp) and isinstance(n.op, ast.BitXor) for n in ast.walk(st)):
            if any(isinstance(n, (ast.For, ast.comprehension, ast.While)) for n in ast.walk(st)) or any(isinstance(n, (ast.GeneratorExp, ast.ListComp)) for n in ast.walk(st)):
                out.append("XOR applied byte by byte")
                self.summary.add("XORs data byte by byte")
        for n in ast.walk(st):
            if isinstance(n, ast.Compare) and len(n.ops) == 1 and isinstance(n.ops[0], (ast.Eq, ast.NotEq)):
                for side in (n.left, n.comparators[0]):
                    if isinstance(side, ast.Constant) and isinstance(side.value, (str, bytes)) and len(side.value) >= 4 and side.value != "__main__":
                        v = side.value
                        text = v.decode("latin-1") if isinstance(v, bytes) else v
                        if re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128}", text):
                            kind = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}[len(text)]
                            out.append(f"compares against a {kind} hex digest")
                        else:
                            out.append(f"compares against a constant: {short(v)}")
                        self.summary.add("compares a value against hard-coded constants (look at them!)")
        for n in ast.walk(st):
            if isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes)):
                text = n.value.decode("latin-1") if isinstance(n.value, bytes) else n.value
                if re.search(r"[A-Za-z0-9_]{2,}\{[^{}]{3,}\}", text):
                    out.append(f"possible flag: {short(n.value)}")
                    self.summary.add("contains something that looks like a flag")
        seen = []
        for o in out:
            if o not in seen:
                seen.append(o)
        return seen[:3]

    def visit_body(self, stmts):
        new = []
        for st in stmts:
            if isinstance(st, ast.Expr) and isinstance(st.value, ast.Constant) and isinstance(st.value.value, str) and st.value.value.startswith(NOTE):
                new.append(st)
                continue
            if not isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.If, ast.For, ast.While, ast.With, ast.Try)):
                for note in self.notes_for(st):
                    new.append(ast.Expr(ast.Constant(NOTE + note)))
            elif isinstance(st, (ast.If, ast.While)):
                for note in self.notes_for(ast.Expr(st.test)):
                    new.append(ast.Expr(ast.Constant(NOTE + note)))
            self.visit(st)
            new.append(st)
        return new

    def generic_visit(self, node):
        for field in ("body", "orelse", "finalbody"):
            stmts = getattr(node, field, None)
            if isinstance(stmts, list) and stmts and isinstance(stmts[0], ast.stmt):
                setattr(node, field, self.visit_body(stmts))
        for h in getattr(node, "handlers", []) or []:
            h.body = self.visit_body(h.body)
        return node


def short(v, n=60):
    r = repr(v)
    return r if len(r) <= n else r[: n - 3] + "..."


def render(tree):
    code = ast.unparse(ast.fix_missing_locations(tree))
    out = []
    for line in code.split("\n"):
        m = re.match(r"^(\s*)('''|\"\"\"|'|\")" + NOTE + r"(.*)\2$", line)
        if m:
            text = m.group(3).encode().decode("unicode_escape", errors="replace") if "\\" in m.group(3) else m.group(3)
            out.append(f"{m.group(1)}# {text}")
        else:
            out.append(line)
    return "\n".join(out) + "\n"


def xor_hints(tree):
    """Try each constant byte list against each string/bytes key (repeating XOR) and against
    small int keys found in the code; report results that read as text (often the flag)."""
    arrays, keys, ints = [], [], set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.List, ast.Tuple)) and len(node.elts) >= 6:
            vals = [e.value for e in node.elts if isinstance(e, ast.Constant) and type(e.value) is int]
            if len(vals) == len(node.elts) and all(0 <= v <= 255 for v in vals):
                arrays.append(bytes(vals))
        elif isinstance(node, ast.Constant):
            v = node.value
            if isinstance(v, bytes) and len(v) >= 6:
                arrays.append(v)
            if isinstance(v, (str, bytes)) and 0 < len(v) <= 64:
                try:
                    keys.append(v.encode("latin-1") if isinstance(v, str) else v)
                except UnicodeEncodeError:
                    pass
            if type(v) is int and 0 < v < 256:
                ints.add(v)

    def readable(b):
        return all(32 <= c < 127 for c in b) and sum(chr(c).isalnum() or chr(c) in "_{}" for c in b) * 10 >= len(b) * 8

    out = []
    for a in dict.fromkeys(arrays):
        for k in dict.fromkeys(keys):
            x = bytes(c ^ k[i % len(k)] for i, c in enumerate(a))
            if readable(x):
                out.append(f"decoded: byte list XOR {k.decode('latin-1')!r} = {x.decode()!r}")
        for k in sorted(ints):
            x = bytes(c ^ k for c in a)
            if readable(x) and (b"{" in x or not readable(a)):
                out.append(f"decoded: byte list XOR {k} = {x.decode()!r}")
    return list(dict.fromkeys(out))[:10]


def deobfuscate(src):
    tree = ast.parse(src)
    stats = {}
    imports_needed = set()
    for _ in range(MAX_ROUNDS):
        env = collect_env(tree)
        cleaner = Cleaner(env, stats)
        tree = cleaner.visit(tree)
        imports_needed |= cleaner.need_imports
        remove_dead_aliases(tree, env, stats)
        tree = ast.fix_missing_locations(tree)
        if not cleaner.changed:
            break
    add_imports(tree, {m for m in imports_needed if re.fullmatch(r"[A-Za-z_][\w.]*", m)})
    renames = rename(tree, stats)
    ann = Annotator()
    ann.generic_visit(tree)
    code = render(tree)
    summary = []
    if stats.get("layers"):
        summary.append(f"Unwrapped {stats['layers']} exec() layer(s): " + "; ".join(dict.fromkeys(stats.get('layer_chain', []))))
    if stats.get("folded"):
        summary.append(f"Decoded {stats['folded']} computed constants (chr() joins, base64, hex, arithmetic...)")
    if stats.get("aliases"):
        summary.append(f"Replaced {stats['aliases']} disguised references (aliases of builtins/modules, __import__, getattr) with the real names")
    if stats.get("opaque"):
        summary.append(f"Removed {stats['opaque']} always-true/always-false conditions (and their dead branches)")
    if stats.get("ifs"):
        summary.append(f"Straightened {stats['ifs']} inverted or empty if statements")
    if stats.get("lambdas"):
        summary.append(f"Turned {stats['lambdas']} lambdas into normal functions or inlined them")
    if stats.get("dead"):
        summary.append(f"Removed {stats['dead']} blocks of unreachable code")
    if stats.get("renamed"):
        summary.append(f"Renamed {stats['renamed']} scrambled identifiers (guessed from how they are used)")
    return {
        "ok": True,
        "code": code,
        "summary": summary,
        "behaviour": xor_hints(tree) + sorted(ann.summary),
        "renames": renames,
        "warnings": stats.get("warnings", []),
    }


def main():
    src = sys.stdin.buffer.read().decode("utf-8", errors="replace")
    try:
        result = deobfuscate(src)
    except SyntaxError as e:
        hint = " It looks like Python 2 code (print statement); only Python 3 is supported." if re.search(r"^\s*print\s+[^(\s]", src, re.M) else ""
        result = {"ok": False, "error": f"not valid Python 3: {e.msg} (line {e.lineno}).{hint}"}
    except RecursionError:
        result = {"ok": False, "error": "the code is nested too deeply to process"}
    sys.stdout.write(json.dumps(result))


if __name__ == "__main__":
    # Obfuscated code can be deeply nested: give the parser plenty of stack.
    sys.setrecursionlimit(200_000)
    threading.stack_size(512 * 1024 * 1024)
    t = threading.Thread(target=main)
    t.start()
    t.join()
