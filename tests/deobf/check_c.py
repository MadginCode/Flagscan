#!/usr/bin/env python3
"""Obfuscate the clean C samples, run `flagscan deobf` on them, and require that the cleaned
code compiles and behaves exactly like the original, with no scrambled names left.

usage: python3 tests/deobf/check_c.py path/to/flagscan
"""
import os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = sys.argv[1]
INPUTS = ["flag{xor_and_go}\n", "flag{nope}\n", "\n", "A" * 200 + "\n"]


def build(src, exe):
    r = subprocess.run(["gcc", "-w", "-O0", "-o", exe, src], capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(r.stderr[-2000:])


def run(exe):
    return [subprocess.run([exe], input=i, capture_output=True, text=True, timeout=10).stdout for i in INPUTS]


samples = sorted(f for f in os.listdir(os.path.join(HERE, "clean")) if f.endswith(".c"))
ok = total = 0
with tempfile.TemporaryDirectory() as d:
    for s in samples:
        clean = os.path.join(HERE, "clean", s)
        build(clean, os.path.join(d, "ref"))
        want = run(os.path.join(d, "ref"))
        for seed in (1, 2, 3):
            total += 1
            obf = os.path.join(d, f"obf{seed}.c")
            with open(obf, "w") as f:
                subprocess.run([sys.executable, os.path.join(HERE, "obfuscate_c.py"), clean, str(seed)], stdout=f, check=True)
            build(obf, os.path.join(d, "obf"))
            assert run(os.path.join(d, "obf")) == want, f"{s} seed {seed}: obfuscator broke the program"
            r = subprocess.run([BIN, "deobf", obf], capture_output=True, text=True)
            out = os.path.join(d, f"clean{seed}.c")
            with open(out, "w") as f:
                f.write(r.stdout)
            try:
                build(out, os.path.join(d, "got"))
                got = run(os.path.join(d, "got"))
            except Exception as e:
                print(f"FAIL {s} seed {seed}: does not compile\n{e}\n{r.stdout}")
                continue
            code = "\n".join(l for l in r.stdout.splitlines() if not l.strip().startswith(("//", "/*")))
            left = re.findall(r"\b[Il1]{5,}\b", code)
            if got != want:
                print(f"FAIL {s} seed {seed}: behaviour changed\n{r.stdout}")
            elif left:
                print(f"FAIL {s} seed {seed}: scrambled names left: {sorted(set(left))[:5]}")
            elif "#define" in code and re.search(r"#define\s+[Il1]{4,}", code):
                print(f"FAIL {s} seed {seed}: obfuscating macros left")
            else:
                ok += 1
print(f"{ok}/{total} obfuscated C programs cleaned and behaving identically")
sys.exit(0 if ok == total else 1)
