# flagscan

Point it at a file or folder from a CTF and it finds the flag, even when it is buried several layers deep: a PNG with a zip appended, holding a gzip of base64 of rot13 text. Every flag is shown with the exact chain of steps that produced it, and anything the scanner extracted (archive members, carved files, repaired images) can be downloaded from the web UI.

One Rust binary, no runtime dependencies, web UI on `http://127.0.0.1:7878`, updates itself from GitHub Releases.

## Run

```sh
flagscan                       # web UI, opens your browser
flagscan scan ./challenge -f 'picoCTF{}' -v
flagscan scan dump.pcap --extract out/      # also save everything extracted
flagscan repair broken.txt -t good.pdf      # rebuild a file with a missing/damaged header
flagscan update                # install the latest release
```

`flagscan scan --help` lists all options. Settings saved in the web UI ("Save as default") also apply to the CLI; `flagscan config-path` shows where they live.

## Try it on the built-in examples

flagscan ships with 52 small challenges, one per technique (base64 chains, XOR, LSB, QR codes, pcaps, Office macros, and so on), so you can see what it does before using it on a real CTF.

- **Web UI**: click **Try the built-in examples**. A checklist shows each technique and whether it was solved; the visual ones (a flag drawn into a bit plane or a spectrogram) open straight in the Stego tools.
- **Terminal**:

  ```sh
  flagscan examples                 # writes them to ./flagscan-examples and lists what each one teaches
  flagscan scan flagscan-examples --wordlist flagscan-examples/wordlist.txt
  flagscan examples --scan          # self-test: scans them and reports solved / missed
  ```

`flagscan examples --scan` exits non-zero if any example is missed, so it also works as a quick check that a build behaves correctly on your machine. The bundle is regenerated with `python3 examples/build.py target/release/flagscan`.

## What it looks through

Every derived blob is scanned again, so these chain in any order up to the depth limit (default 10).

| Module | Covers |
| --- | --- |
| Encodings | base64, base64url, base32, base45, base58, base62, base91, ascii85, hex (plain, `de:ad`, `\x41`, `0x41`), binary, Hamming codes (below), decimal, octal, URL, HTML entities, quoted-printable, uuencode, Morse, Bacon, Brainfuck, Ook, UTF-16 LE/BE strings |
| Archives | zip (with password guessing + wordlist), tar, 7z (with password guessing + wordlist), gzip, zlib, bzip2, xz, lzma, zstd |
| Metadata | EXIF; PNG text chunks, unknown chunks, data after IEND, IHDR CRC mismatch (brute-forces the real width/height and gives you the repaired image), pixel data taller than the header; JPEG comments and data after EOI; PDF streams (FlateDecode, LZW, ASCIIHex, ASCII85, RunLength filters) and page text, with fonts mapped through their ToUnicode tables (Word and LibreOffice store text as glyph numbers) and kerned pieces joined; OLE / compound files with VBA macro source (MS-OVBA decompressed); pcap/pcapng TCP/UDP/ICMP flows with HTTP file extraction (chunked + gzip/deflate bodies, multipart uploads) and FTP transfer hints, DNS query names (and joined first labels for exfil), USB keyboard keystrokes; repaired PNG/JPEG signatures |
| QR / barcodes | QR, Data Matrix, Aztec, PDF417 and common 1D barcodes, decoded from any image (including carved, repaired, or LSB-extracted images) |
| Embedded files | binwalk-style carving by magic bytes |
| LSB stego | zsteg-style bit planes for PNG/BMP/GIF/TIFF/WebP (R, G, B, A, RGB, BGR, RGBA; 1 and 2 bits; both bit orders; row and column order) and WAV samples |
| Ciphers | single-byte and short repeating-key XOR, Caesar (any shift), ROT13, ROT47, Atbash, and Vigenere, all recovered by known plaintext on your flag prefix (fast on big files); whole files XORed to hide a PNG/zip/PDF header; reversed data |

**Hamming codes:** a long run of 0s and 1s is also tried as Hamming(7,4), (15,11) and (31,26), and as the extended SECDED versions (8,4), (16,11) and (32,26). Parity bits can sit at the power-of-two positions, before the data, or after it. Single flipped bits are corrected, and the finding tells you which variant and how many bits were fixed. Spaces or line breaks between groups are fine; groups of a consistent size (say 7) narrow the search to that block size.

Binary files are tried too, for challenges that hand you a whole file stored as Hamming codewords: as one packed bit stream (either bit order), or one codeword per byte, per 16-bit word or per 32-bit word (either byte order, spare bit at the top or bottom). Only the first few blocks are decoded unless they come out as a known file type or readable text, so this costs almost nothing on ordinary files. The decoded file is then scanned like any other.

To scan a string you were given instead of a file, use `--text`:

```sh
flagscan scan --text "0110011 1001100 ..."
echo "0110011 1001100 ..." | flagscan scan --text -
```

Flag formats: enter prefixes like `flag{}`, `CTF{`, `picoCTF`. Prefix case is ignored by default. Add a custom regex for odd formats, or turn on "Also report any word{…}" when you don't know the format (noisier).

The Hints tab lists what looked suspicious even when no flag matched: an encrypted entry the password list did not open, a resized PNG, readable text in an LSB plane, or a high-entropy file that is probably encrypted. That is usually the next step.

### Cracking, limits, and reports

- **Wordlist**: point the wordlist field (or `--wordlist rockyou.txt`) at a password list to crack encrypted zip and 7z archives. Your explicit passwords and a short built-in list are tried first, then the wordlist (capped at 1,000,000 entries).
- **Parallel scanning**: folders are scanned across worker threads (one per CPU by default; set with `--threads` or the Threads field).
- **Per-file timeout**: `--timeout <ms>` (or the Per-file timeout field) abandons any single file that takes too long and moves on, so one pathological file can't stall a folder scan.
- **Reports**: download a Markdown or JSON report from the web UI after a scan, or write one from the CLI with `--report out.md` / `--report out.json`. Every input file also gets a triage line (type, size, SHA-256, entropy).

## Rebuild a broken file

Some challenges hand you a file whose header has been stripped or overwritten, like a PDF saved as a "text file" with no `%PDF` header. Give flagscan a good file of the same type and it clones that file's header in:

```sh
flagscan repair broken.txt --template good.pdf      # writes broken.repaired.pdf next to it
flagscan repair broken.txt --template good.pdf --scan   # and scan the result for flags
```

In the web UI, use **Rebuild a broken file**: drop the broken file and (optionally) a good one, click **Rebuild**, then download, open, or scan the result.

**PDFs** get extra care, because a PDF's cross-reference table stores the byte offset of every object, so a header of the wrong length makes strict readers reject the file. flagscan works out the length the original header had (from `startxref`, or from the table's own entries, including compressed cross-reference streams), pads the cloned header to exactly that length so every offset is correct again, and puts back a missing `startxref` / `%%EOF`. If the offsets can't be reused, it rebuilds the cross-reference table and trailer. The template is optional for PDFs; without one a standard `%PDF-1.7` header is used. When scanning, header-less PDFs are rebuilt automatically so their streams get searched.

**Other formats** (PNG, JPEG, GIF, ZIP, 7z, gzip, bzip2, xz, zstd, RAR, ELF, BMP, TIFF, WAV, WebP, OLE, pcap, Ogg): the template's header bytes are copied in. flagscan detects whether the original bytes were overwritten or removed; force it with `--mode replace` or `--mode insert`, or set the header length with `--header-bytes N` for formats it doesn't know.

## Clean up obfuscated Python or C

Reversing challenges often hand you a script with names like `IIlIIllI`, `exec(zlib.decompress(base64...))` layers, lambdas, inverted ifs, or C full of `#define` tricks. flagscan turns it back into readable code:

```sh
flagscan deobf chall.py                  # clean code on stdout, notes on stderr
flagscan deobf chall.c -o chall.clean.c --scan
```

In the web UI, paste or drop the file into **Clean up obfuscated code**.

The input is analysed, never run. For **Python** (needs Python 3.9+ on the PATH, or set `FLAGSCAN_PYTHON`) it works on the syntax tree:

- unwraps `exec`/`eval` layers built from base64, base32/85, hex, zlib, bz2, lzma, rot13 and string tricks, including `getattr(__builtins__, 'exec')` and friends (marshalled bytecode is reported, not decompiled: use pycdc for that)
- computes disguised constants: `chr()` joins, `bytes.fromhex`, base64, string slicing, arithmetic
- replaces aliases (`x = print`, `__import__('os')`, `globals()['...']`) with the real names
- removes always-true/false conditions and dead code, straightens `if not x: pass / else:` blocks
- turns lambdas into `def`s or inlines them
- renames scrambled names from how they are used (`key`, `check`, `encrypt`, `xor_data`, `EXPECTED`, `Cipher`...)
- adds comments where it hashes, encrypts, XORs, seeds a random generator, runs shell commands or opens sockets

For **C/C++** it works on tokens: expands obfuscating macros (keyword aliases, token pasting), decodes `\x` strings and character codes, folds constant arithmetic like `(0x6d^0x61)`, straightens inverted ifs, renames identifiers (`tea_encrypt`, `crc32`, `rc4_init`, `check`, `key`, `buf`, `i`/`j`...), marks well-known constants (TEA delta, MD5/SHA/CRC-32/FNV, AES S-box), and formats the result with `clang-format` when it's installed.

Both try every constant byte array against every string and small integer key with XOR, so the typical `input[i] ^ KEY[i % n] != EXPECTED[i]` checker prints the flag directly. Names are guesses: the code keeps working, but read the rename table if something looks off. Use `--rename-all` to also rename short names like `a` or `x1`.

## Find hidden pages (gobuster-style)

For web challenges, flagscan brute-forces content like gobuster and scans everything it finds for flags: a flag in an HTML comment, a base64 value in a response header or cookie, or a file inside a downloadable `backup.zip`.

In the web UI, open **Find hidden pages**, pick a mode, enter the target and press **Start**. Results stream in live, can be filtered and sorted, and export as text or CSV. From a terminal the flags mirror gobuster's:

```sh
flagscan bust http://10.10.10.5/ -x php,txt,bak --depth 1      # paths and files, one level of recursion
flagscan bust "http://10.10.10.5/page.php?file=FUZZ"            # fuzz a parameter
flagscan bust http://target.htb/ -m vhost                       # virtual hosts via the Host header
flagscan bust target.htb -m dns                                 # subdomains via DNS
flagscan bust https://10.10.10.5/ -k -w /usr/share/wordlists/dirb/big.txt -t 50 -H "Cookie: role=admin"
```

- **Wordlists:** a built-in list of common web paths (including `.git`, `.env`, backups and editor swap files) and one of subdomains, so it works without anything installed. dirb, dirbuster and SecLists lists found on the machine appear in the UI's picker, and you can upload or point to any file.
- **Wildcards:** before starting it requests paths that can't exist. If the site answers those with 200 (a "soft 404") or redirects everything, responses of that status and size are hidden automatically. In vhost mode, hosts that answer like the default site are hidden. DNS mode detects wildcard records the same way.
- **Filters and options:** status codes to show or hide (`-s`, `-b`, 404 hidden by default), sizes to hide, extensions, trailing slash, recursion depth, redirects, method, headers, cookies, basic auth, user agent, timeout, per-thread delay, and ignoring TLS errors for self-signed certificates.

Only point it at targets you are allowed to test.

## Auto-update

The app checks the latest GitHub release of `MadginCode/Flagscan` at startup and again every few hours while it runs; the web UI also rechecks when the page has been open a while, and has a **Check for updates** button. If a newer version exists, **Update and restart** downloads the build for your platform, verifies its SHA-256, replaces the binary and restarts in place. `flagscan update` does the same from a terminal; `--no-update-check` turns the automatic check off.

The GitHub API allows only 60 requests an hour per IP without a token, which a shared office or campus network can use up. When the API fails, flagscan reads the latest version from github.com directly and downloads the release archive from its public URL, checked against the release's `SHA256SUMS`. Set `FLAGSCAN_UPDATE_NO_API=1` to always use that route.

If the check fails, the web UI says why. The usual fixes:

- **Behind a proxy:** start flagscan with `HTTPS_PROXY=http://proxy:port` set. Certificates come from the operating system's store, so TLS-inspecting corporate proxies work.
- **Rate-limited or private repo:** export `GITHUB_TOKEN` (or `GH_TOKEN`).
- **Can't replace the file:** flagscan overwrites its own binary, so keep it in a folder your account can write to.

### Publishing a release

Bump `version` in `Cargo.toml` and push to `main`. If no tag exists for that version yet, `.github/workflows/release.yml` builds Linux (x86_64, arm64), macOS (Apple silicon, Intel) and Windows (x64), creates the `vX.Y.Z` tag, and publishes the release with the archives plus `SHA256SUMS`. Pushes that don't change the version publish nothing.

You can also push a tag yourself (`git tag v0.3.0 && git push --tags`); it must match the Cargo version or the workflow stops.

If you fork or rename the repo, change `REPO_OWNER` / `REPO_NAME` in `src/update.rs`.

### Code signing (optional)

The release workflow signs the macOS and Windows binaries when the matching repository secrets are set, and otherwise ships them unsigned. To enable it, add `MACOS_CERT_P12` (base64 of your `.p12`), `MACOS_CERT_PASSWORD`, `MACOS_SIGN_IDENTITY`, and for Windows `WINDOWS_CERT_PFX` (base64 of your `.pfx`) and `WINDOWS_CERT_PASSWORD`. macOS notarization (stapling) is left out; add an `xcrun notarytool` step if you need it.

## Watch mode

For a live CTF, point flagscan at your downloads folder and it scans each new or changed file as it lands, printing any flag with its decode chain:

```sh
flagscan watch ~/Downloads/ctf -f 'picoCTF{}'
```

## Build from source and tests

```sh
cargo build --release   # target/release/flagscan
```

Pure Rust apart from the TLS crypto, so it builds on Linux, macOS and Windows with a normal Rust toolchain.

`tests/make_fixtures.py` generates layered challenges hiding 50 flags (needs `pillow py7zr zstandard qrcode` and the `zip` command). CI runs the scanner over them and fails if any flag is missed.

```sh
python3 tests/make_fixtures.py target/fixtures/files
./target/release/flagscan scan target/fixtures/files
```

`tests/deobf/` obfuscates clean Python and C programs in several ways, runs `flagscan deobf` on them, and requires the cleaned code to behave exactly like the original (C is compiled with gcc), with no scrambled names or `exec` layers left:

```sh
python3 tests/deobf/check_py.py target/release/flagscan
python3 tests/deobf/check_c.py target/release/flagscan
```

The parsers are fuzzed with `cargo-fuzz` (the `fuzz/` crate):

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run scan
```

## Security notes

The API can read any file the user can, so the server binds to `127.0.0.1` only, rejects requests whose `Host` is not localhost (DNS rebinding), and requires a custom header on every write request (blocks cross-site form posts). Uploaded file names are sanitised so they cannot escape the temporary upload folder. Decompression is capped per blob (`max_node_size`) against zip bombs.

## Not covered

Visual stego (a flag drawn in a bit plane or spectrogram) can't be read automatically, but the web UI's **Stego tools** render every bit plane of an image and the spectrogram of a WAV so you can spot it; there's also a hex viewer on each extracted file. For anything deeper, open the file in StegSolve or Audacity. steghide/outguess-protected JPEGs need a passphrase cracker (stegseek). RAR archives are flagged but not extracted. Memory images are only string-scanned; use Volatility for real analysis.
