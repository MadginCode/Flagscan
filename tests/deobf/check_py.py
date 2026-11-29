"""Obfuscate each clean sample with several seeds, deobfuscate it, and require the cleaned
program to behave exactly like the original. Also report leftover scrambled names / exec.

Usage: python3 tests/deobf/check_py.py path/to/deobf.py   (or the flagscan binary with --bin)
"""
import json, os, re, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = sys.argv[1]
INPUTS = {"checker.py": ["flag{xor_and_go}\n", "wrong\n", "flag{xor_and_gO}\n"],
          "cipher.py": ["Attack at Dawn\n", "Hello, World!\n"],
          "game.py": ["4 7 10 12 3 8\n", "1 2 3\n", "0\n"]}

def run(path, data):
    p = subprocess.run([sys.executable, path], input=data, capture_output=True, text=True, timeout=30)
    return p.stdout + ("ERR:" + p.stderr.strip().splitlines()[-1] if p.returncode else "")

def deobf(src_path):
    if TOOL.endswith(".py"):
        p = subprocess.run([sys.executable, "-I", TOOL], stdin=open(src_path), capture_output=True, text=True, timeout=120)
        r = json.loads(p.stdout)
        if not r["ok"]:
            raise RuntimeError(r["error"])
        return r["code"]
    p = subprocess.run([TOOL, "deobf", src_path], capture_output=True, text=True, timeout=120)
    if p.returncode:
        raise RuntimeError(p.stderr)
    return p.stdout

ok = total = 0
for name, inputs in INPUTS.items():
    clean = os.path.join(HERE, "clean", name)
    for seed in (1, 2, 3):
        total += 1
        obf = f"/tmp/fs_obf_{seed}_{name}"
        out = f"/tmp/fs_deobf_{seed}_{name}"
        with open(obf, "w") as f:
            subprocess.run([sys.executable, "-I", os.path.join(HERE, "obfuscate_py.py"), clean, str(seed)], stdout=f, check=True)
        try:
            code = deobf(obf)
        except Exception as e:
            print(f"FAIL {name} seed {seed}: deobfuscation error: {e}")
            continue
        open(out, "w").write(code)
        bad = [i for i in inputs if run(clean, i) != run(out, i)]
        leftovers = sorted(set(re.findall(r"\b[iIl1]{6,}\b", code)))
        has_exec = bool(re.search(r"^[^#\n]*\bexec\(", code, re.M))
        if bad or leftovers or has_exec:
            print(f"FAIL {name} seed {seed}: behaviour differs on {len(bad)} input(s); scrambled names left: {leftovers[:5]}; exec left: {has_exec}")
            for i in bad[:1]:
                print("   want:", run(clean, i)[:200].replace("\n", " | "))
                print("   got: ", run(out, i)[:200].replace("\n", " | "))
        else:
            ok += 1
print(f"{ok}/{total} obfuscated programs cleaned and behaving identically")
sys.exit(0 if ok == total else 1)
