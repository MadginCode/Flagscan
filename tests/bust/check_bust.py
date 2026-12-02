#!/usr/bin/env python3
"""Run `flagscan bust` in each mode against a local test site and require every flag.

usage: python3 tests/bust/check_bust.py path/to/flagscan
"""
import os, socket, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = sys.argv[1]


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


p1, p2 = free_port(), free_port()
procs = [subprocess.Popen([sys.executable, os.path.join(HERE, "site.py"), str(p1)]),
         subprocess.Popen([sys.executable, os.path.join(HERE, "site.py"), str(p2), "soft"])]
time.sleep(1)
soft = os.path.join(os.environ.get("TMPDIR", "/tmp"), "flagscan-soft-words.txt")
with open(soft, "w") as f:
    f.write("a\nb\nreal\nindex\n")
cases = [
    (["bust", f"http://127.0.0.1:{p1}", "--depth", "1"], ["flag{header_flag}", "flag{zip_in_backup}", "flag{busted_it}"]),
    (["bust", f"http://127.0.0.1:{p1}/page.php?file=FUZZ"], ["flag{fuzz_hit}"]),
    (["bust", f"http://localhost:{p1}", "-m", "vhost"], ["flag{vhost_found}"]),
    (["bust", f"http://127.0.0.1:{p2}", "-w", soft], ["flag{soft404_beaten}"]),
]
bad = 0
try:
    for args, want in cases:
        r = subprocess.run([BIN, *args, "--format", "flag"], capture_output=True, text=True, timeout=120)
        out = r.stdout + r.stderr
        missing = [f for f in want if f not in out]
        dup = len(set(l for l in r.stdout.splitlines())) != len(r.stdout.splitlines())
        if r.returncode or missing or dup:
            bad += 1
            print(f"FAIL {' '.join(args)}: missing {missing} duplicates={dup}\n{out}")
        else:
            print(f"ok   {' '.join(args[1:2])} {args[2:4] if len(args) > 2 else ''}")
finally:
    for p in procs:
        p.terminate()
print(f"{len(cases) - bad}/{len(cases)} bust scenarios found every flag")
sys.exit(1 if bad else 0)
