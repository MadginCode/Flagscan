//! Rebuild a file whose header is missing or damaged, optionally cloning the header from a good
//! "template" file of the same type.
//!
//! PDFs get special care: the cross-reference table at the end of a PDF stores the byte offset of
//! every object, so putting a header back in front shifts them all. We first try to restore the
//! *original* header length exactly (worked out from `startxref`), which keeps every offset valid
//! even for PDFs with compressed xref streams. If that isn't possible, we rebuild the
//! cross-reference table and trailer from scratch.

use super::util;
use regex::bytes::Regex;
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::LazyLock;

#[derive(Debug, Serialize)]
pub struct Repaired {
    #[serde(skip)]
    pub data: Vec<u8>,
    pub kind: String,
    pub steps: Vec<String>,
}

/// How a generic (non-PDF) header is put back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Mode {
    /// Work it out from the file contents.
    #[default]
    Auto,
    /// The header bytes are there but damaged: overwrite them.
    Replace,
    /// The header bytes were removed: insert them in front.
    Insert,
}

impl std::str::FromStr for Mode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "auto" | "" => Ok(Mode::Auto),
            "replace" => Ok(Mode::Replace),
            "insert" => Ok(Mode::Insert),
            _ => Err(format!("unknown mode '{s}' (use auto, replace or insert)")),
        }
    }
}

const DEFAULT_PDF_HEADER: &[u8] = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n";

// Any non-digit may precede an object header: damaged headers often run straight into "1 0 obj".
static OBJ: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?-u)(?:\A|[^0-9])(\d{1,10})[\r\n\t \x0c]+(\d{1,5})[\r\n\t \x0c]+obj\b").unwrap());
static STARTXREF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"startxref[\r\n\t \x0c]+(\d{1,12})").unwrap());
static XREF_KW: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:\A|[\r\n\t \x0c])xref[\r\n\t \x0c]").unwrap());
static XREF_ENTRY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(\d{10}) (\d{5}) ([nf])").unwrap());
static SUBSECTION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A[\r\n\t \x0c]*(\d+)[ \t]+(\d+)[ \t]*\r?\n").unwrap());
static ROOT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"/Root[\r\n\t \x0c]+(\d+)[\r\n\t \x0c]+(\d+)[\r\n\t \x0c]+R").unwrap());
static INFO: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"/Info[\r\n\t \x0c]+(\d+)[\r\n\t \x0c]+(\d+)[\r\n\t \x0c]+R").unwrap());
static CATALOG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"/Type[\r\n\t \x0c]*/Catalog\b").unwrap());
static XREF_STREAM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"/Type[\r\n\t \x0c]*/XRef\b").unwrap());

/// Byte offset of the first `N G obj` header (pointing at the digits), if any.
fn first_obj(d: &[u8]) -> Option<usize> {
    OBJ.captures(d).map(|c| c.get(1).unwrap().start())
}

/// Does this look like PDF content (objects + `endobj`) whatever its first bytes are?
pub fn looks_like_pdf_body(d: &[u8]) -> bool {
    let head = &d[..d.len().min(1 << 20)];
    first_obj(head).is_some_and(|p| p < 64 * 1024) && memchr::memmem::find(d, b"endobj").is_some()
}

pub fn repair(broken: &[u8], template: Option<&[u8]>, mode: Mode, header_bytes: Option<usize>) -> Result<Repaired, String> {
    if broken.is_empty() {
        return Err("the broken file is empty".into());
    }
    let tkind = template.and_then(util::sniff);
    if let (Some(t), None) = (template, tkind)
        && !(t.starts_with(b"%PDF") || header_bytes.is_some()) {
            return Err("the template isn't a file type flagscan recognises; pass the header length to copy".into());
        }
    let template_is_pdf = template.is_some_and(|t| memchr::memmem::find(&t[..t.len().min(1024)], b"%PDF-").is_some());
    if template_is_pdf || (template.is_none() && looks_like_pdf_body(broken)) {
        return pdf(broken, template);
    }
    match template {
        Some(t) => generic(broken, t, tkind, mode, header_bytes),
        None => Err("couldn't tell what kind of file this is; give a good file of the same type as the template".into()),
    }
}

// ------------------------------------------------------------------------------------------ PDF

fn pdf(broken: &[u8], template: Option<&[u8]>) -> Result<Repaired, String> {
    let mut steps = Vec::new();
    let body = first_obj(broken).ok_or("no PDF objects (\"1 0 obj\") found in the broken file")?;

    // Header candidates, best first: the template's full header, then shortened forms that still
    // carry its version (needed when the original header was shorter than the template's).
    let (candidates, from_template) = match template {
        Some(t) => {
            let start = memchr::memmem::find(t, b"%PDF-").ok_or("the template has no %PDF- header")?;
            let end = first_obj(&t[start..]).map(|p| start + p).unwrap_or(t.len()).min(start + 1024);
            let mut full = t[start..end].to_vec();
            while full.last().is_some_and(|b| matches!(b, b' ' | b'\t')) {
                full.pop();
            }
            if !full.ends_with(b"\n") && !full.ends_with(b"\r") {
                full.push(b'\n');
            }
            let line = full.split(|b| *b == b'\n' || *b == b'\r').next().unwrap_or(b"%PDF-1.7").to_vec();
            let mut with_marker = line.clone();
            with_marker.extend_from_slice(b"\n%\xe2\xe3\xcf\xd3\n");
            let mut bare = line;
            bare.push(b'\n');
            (vec![full, with_marker, bare], true)
        }
        None => (vec![DEFAULT_PDF_HEADER.to_vec(), b"%PDF-1.7\n".to_vec()], false),
    };

    if body == 0 {
        steps.push("The file starts directly with PDF objects: its header is missing.".into());
    } else if broken.starts_with(b"%PDF-") {
        steps.push(format!("The file already has a header ({}); replacing it.", describe_header(&broken[..body])));
    } else {
        steps.push(format!("The first {body} bytes before the first object are not a valid PDF header; replacing them."));
    }

    // 1) Restore the original header length so every stored offset is valid again.
    if let Some((new, header, mut more)) = restore_exact(broken, body, &candidates) {
        steps.push(header_step(&header, &candidates[0], from_template));
        steps.append(&mut more);
        if version_below_15(&header) && memchr::memmem::find(broken, b"/XRef").is_some() {
            steps.push("Note: the header says a version older than PDF 1.5, but the file uses compressed cross-references (a 1.5 feature). Most readers accept this.".into());
        }
        return Ok(finish(new, steps));
    }

    // 2) Otherwise rebuild the cross-reference table and trailer.
    let header = candidates[0].clone();
    steps.push(header_step(&header, &candidates[0], from_template));
    let mut new = header;
    new.extend_from_slice(&broken[body..]);
    let mut more = rebuild_xref(&mut new, broken);
    steps.append(&mut more);
    Ok(finish(new, steps))
}

fn version_below_15(h: &[u8]) -> bool {
    h.get(5..8).is_some_and(|v| v[0] == b'1' && v[1] == b'.' && v[2] < b'5')
}

fn header_step(used: &[u8], full: &[u8], from_template: bool) -> String {
    match (from_template, used.len() < full.len()) {
        (true, false) => format!("Cloned the header from the template: {}", describe_header(used)),
        (true, true) => format!("Cloned the template's header version {}, shortened to fit the space the original header took.", describe_header(used)),
        (false, _) => format!("No template given: used a standard header ({}).", describe_header(used)),
    }
}

fn describe_header(h: &[u8]) -> String {
    let line = h.split(|b| *b == b'\n' || *b == b'\r').next().unwrap_or(h);
    format!("\"{}\"", util::preview(line, 40))
}

fn finish(mut data: Vec<u8>, mut steps: Vec<String>) -> Repaired {
    let tail = &data[data.len().saturating_sub(1024)..];
    if memchr::memmem::find(tail, b"%%EOF").is_none() {
        if !data.ends_with(b"\n") {
            data.push(b'\n');
        }
        data.extend_from_slice(b"%%EOF\n");
        steps.push("Added the missing %%EOF end marker.".into());
    }
    let kind = util::sniff(&data).unwrap_or("data").to_string();
    Repaired { data, kind, steps }
}

/// Put back a header of exactly the length the file's offsets expect. Works for classic xref
/// tables and compressed xref streams alike, because it never rewrites the table itself. The
/// expected length comes from `startxref` if present, otherwise from the table's own entries.
fn restore_exact(broken: &[u8], body: usize, candidates: &[Vec<u8>]) -> Option<(Vec<u8>, Vec<u8>, Vec<String>)> {
    let sx = STARTXREF.captures_iter(broken).last();
    let search_end = sx.as_ref().map(|c| c.get(0).unwrap().start()).unwrap_or(broken.len());
    let startx: Option<usize> = sx.as_ref().and_then(|c| parse(&c[1]));

    // The newest cross-reference section: a classic `xref` keyword or an xref-stream object.
    let classic = XREF_KW.find_iter(&broken[..search_end]).last().map(|m| m.end() - 5);
    let stream = OBJ
        .captures_iter(&broken[..search_end])
        .map(|c| c.get(1).unwrap().start())
        .filter(|&p| XREF_STREAM.is_match(&broken[p..(p + 1024).min(broken.len())]))
        .last();
    let (target, is_classic) = match (classic, stream) {
        (Some(c), Some(st)) => if c > st { (c, true) } else { (st, false) },
        (Some(c), None) => (c, true),
        (None, Some(st)) => (st, false),
        (None, None) => return None,
    };
    if target < body {
        return None;
    }
    let rel = target - body;

    let mut steps = Vec::new();
    let need = match startx {
        Some(x) if x >= rel => x - rel,
        _ => {
            // No usable startxref: infer the header length from where the entries say objects are.
            let entries = if is_classic { classic_entries(broken, target) } else { stream_entries(broken, target)? };
            let need = infer_header_len(broken, body, &entries)?;
            steps.push(format!("There was no usable startxref; worked out the original header length ({need} bytes) from the cross-reference entries."));
            need
        }
    };
    if need > body + 64 * 1024 {
        return None;
    }
    let header = candidates.iter().find(|h| h.len() <= need)?.clone();

    let mut new = header.clone();
    match need - header.len() {
        0 => {}
        1 => new.push(b'\n'),
        n => {
            new.push(b'%');
            new.extend(std::iter::repeat_n(b' ', n - 2));
            new.push(b'\n');
        }
    }
    new.extend_from_slice(&broken[body..]);
    let x = need + rel;
    if need > header.len() {
        steps.push(format!("Padded the new header to {need} bytes, the length the file's offsets were computed with, so every offset stays correct."));
    } else {
        steps.push(format!("The new header is exactly {need} bytes, the length the file's offsets expect."));
    }

    // Verify: the section is where startxref says, and entries land on their objects.
    let lands = if is_classic { new.get(x..x + 4) == Some(b"xref") } else { OBJ.captures(&new[x..]).is_some_and(|c| c.get(1).unwrap().start() == 0) };
    if !lands {
        return None;
    }
    let entries = if is_classic { classic_entries(&new, x) } else { stream_entries(&new, x).unwrap_or_default() };
    let (ok, total) = count_landing(&new, &entries);
    if total > 0 && ok * 10 < total * 8 {
        return None;
    }
    let what = if is_classic { "cross-reference table" } else { "compressed cross-reference stream" };
    if total > 0 {
        steps.push(format!("Checked the {what}: {ok} of {total} entries point at their objects."));
    }
    if is_classic && memchr::memmem::find(&new[x..], b"trailer").is_none() {
        return None; // a classic table needs its trailer; rebuild instead
    }
    if startx != Some(x) {
        if !new.ends_with(b"\n") {
            new.push(b'\n');
        }
        new.extend_from_slice(format!("startxref\n{x}\n%%EOF\n").as_bytes());
        steps.push("Added the missing startxref pointer.".into());
    }
    Some((new, header, steps))
}

/// Header length that makes most entries' offsets land on their `N G obj` in the broken file.
fn infer_header_len(broken: &[u8], body: usize, entries: &[(usize, usize)]) -> Option<usize> {
    let mut positions: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();
    for c in OBJ.captures_iter(broken) {
        if let Some(n) = parse(&c[1]) {
            positions.insert(n, c.get(1).unwrap().start());
        }
    }
    let mut votes: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();
    for &(num, off) in entries.iter().take(200) {
        if let Some(&p) = positions.get(&num)
            && p >= body
            && off >= p - body
        {
            *votes.entry(off - (p - body)).or_default() += 1;
        }
    }
    let (need, n) = votes.into_iter().max_by_key(|(_, n)| *n)?;
    (n >= 2 || entries.len() == 1).then_some(need)
}

fn count_landing(d: &[u8], entries: &[(usize, usize)]) -> (usize, usize) {
    let mut ok = 0;
    let total = entries.len().min(50);
    for &(num, off) in entries.iter().take(50) {
        if off < d.len()
            && let Some(c) = OBJ.captures(&d[off..])
            && c.get(1).unwrap().start() == 0
            && parse(&c[1]) == Some(num)
        {
            ok += 1;
        }
    }
    (ok, total)
}

/// In-use (num, offset) entries of the classic table starting at `x` (the `xref` keyword).
fn classic_entries(d: &[u8], x: usize) -> Vec<(usize, usize)> {
    let mut pos = x + 4;
    let mut out = Vec::new();
    while let Some(c) = SUBSECTION.captures(&d[pos..]) {
        let first = parse(&c[1]).unwrap_or(0);
        let count = parse(&c[2]).unwrap_or(0);
        pos += c.get(0).unwrap().end();
        for i in 0..count.min(1_000_000) {
            let Some(e) = XREF_ENTRY.captures(d.get(pos..pos + 20).unwrap_or(&[])) else { return out };
            pos += 20;
            if &e[3] == b"n"
                && let Some(off) = parse(&e[1])
            {
                out.push((first + i, off));
            }
        }
    }
    out
}

/// In-use, uncompressed (type 1) entries of the xref stream object at `pos`.
fn stream_entries(d: &[u8], pos: usize) -> Option<Vec<(usize, usize)>> {
    let s = memchr::memmem::find(&d[pos..(pos + 8192).min(d.len())], b"stream")? + pos;
    let dict = String::from_utf8_lossy(&d[pos..s]).into_owned();
    let mut start = s + 6;
    if d.get(start) == Some(&b'\r') {
        start += 1;
    }
    if d.get(start) == Some(&b'\n') {
        start += 1;
    }
    let end = memchr::memmem::find(&d[start..], b"endstream")? + start;
    let raw = &d[start..end];
    let data = if dict.contains("/FlateDecode") || dict.contains("/Fl ") || dict.contains("/Fl/") {
        util::read_limited(flate2::read::ZlibDecoder::new(raw), 64 << 20)?
    } else {
        raw.to_vec()
    };
    let nums = |key: &str| -> Option<Vec<usize>> {
        let i = dict.find(key)? + key.len();
        let rest = &dict[i..];
        let open = rest.find('[')?;
        let close = rest[open..].find(']')? + open;
        Some(rest[open + 1..close].split_whitespace().filter_map(|t| t.parse().ok()).collect())
    };
    let int = |key: &str| -> Option<usize> {
        let i = dict.find(key)? + key.len();
        dict[i..].split(|c: char| !c.is_ascii_digit()).find(|t| !t.is_empty())?.parse().ok()
    };
    let w = nums("/W")?;
    if w.len() != 3 || w.iter().sum::<usize>() == 0 {
        return None;
    }
    let row = w.iter().sum::<usize>();
    let predictor = int("/Predictor").unwrap_or(1);
    let data = if predictor >= 10 { png_unpredict(&data, int("/Columns").unwrap_or(row))? } else { data };
    let size = int("/Size").unwrap_or(0);
    let index = nums("/Index").unwrap_or_else(|| vec![0, size]);
    let field = |r: &[u8], a: usize, b: usize| r[a..b].iter().fold(0usize, |acc, &x| (acc << 8) | x as usize);

    let mut out = Vec::new();
    let mut rows = data.chunks_exact(row);
    for pair in index.chunks_exact(2) {
        for k in 0..pair[1] {
            let Some(r) = rows.next() else { return Some(out) };
            let ty = if w[0] == 0 { 1 } else { field(r, 0, w[0]) };
            if ty == 1 {
                out.push((pair[0] + k, field(r, w[0], w[0] + w[1])));
            }
        }
    }
    Some(out)
}

/// Undo PNG row predictors (used by xref streams with /Predictor >= 10).
fn png_unpredict(d: &[u8], cols: usize) -> Option<Vec<u8>> {
    let stride = cols + 1;
    let mut out = Vec::with_capacity(d.len());
    let mut prev = vec![0u8; cols];
    for chunk in d.chunks_exact(stride) {
        let (ft, src) = (chunk[0], &chunk[1..]);
        let mut cur = vec![0u8; cols];
        for i in 0..cols {
            let left = if i > 0 { cur[i - 1] } else { 0 };
            let up = prev[i];
            let ul = if i > 0 { prev[i - 1] } else { 0 };
            cur[i] = src[i].wrapping_add(match ft {
                0 => 0,
                1 => left,
                2 => up,
                3 => ((left as u16 + up as u16) / 2) as u8,
                4 => {
                    let p = left as i16 + up as i16 - ul as i16;
                    let (pa, pb, pc) = ((p - left as i16).abs(), (p - up as i16).abs(), (p - ul as i16).abs());
                    if pa <= pb && pa <= pc { left } else if pb <= pc { up } else { ul }
                }
                _ => return None,
            });
        }
        out.extend_from_slice(&cur);
        prev = cur;
    }
    Some(out)
}

/// Append a fresh classic cross-reference table and trailer covering every top-level object.
fn rebuild_xref(new: &mut Vec<u8>, original: &[u8]) -> Vec<String> {
    let mut steps = Vec::new();
    let mut objs: BTreeMap<usize, (usize, u32)> = BTreeMap::new();
    for c in OBJ.captures_iter(new) {
        let (Some(n), Some(g)) = (parse(&c[1]), parse(&c[2])) else { continue };
        objs.insert(n, (c.get(1).unwrap().start(), g as u32)); // later definitions win
    }
    let size = objs.keys().next_back().map(|n| n + 1).unwrap_or(1);

    let root = ROOT.captures_iter(original).last().map(|c| format!("{} {} R", s(&c[1]), s(&c[2]))).or_else(|| {
        objs.iter().find_map(|(n, (off, g))| {
            let end = memchr::memmem::find(&new[*off..], b"endobj").map(|e| off + e).unwrap_or(new.len()).min(off + 4096);
            CATALOG.is_match(&new[*off..end]).then(|| format!("{n} {g} R"))
        })
    });
    let info = INFO.captures_iter(original).last().map(|c| format!("{} {} R", s(&c[1]), s(&c[2])));

    if !new.ends_with(b"\n") {
        new.push(b'\n');
    }
    let xref_at = new.len();
    let mut t = format!("xref\n0 {size}\n0000000000 65535 f \n");
    for i in 1..size {
        match objs.get(&i) {
            Some((off, g)) => t.push_str(&format!("{off:010} {g:05} n \n")),
            None => t.push_str("0000000000 00000 f \n"),
        }
    }
    t.push_str(&format!("trailer\n<< /Size {size}"));
    if let Some(r) = &root {
        t.push_str(&format!(" /Root {r}"));
    }
    if let Some(i) = &info {
        t.push_str(&format!(" /Info {i}"));
    }
    t.push_str(&format!(" >>\nstartxref\n{xref_at}\n%%EOF\n"));
    new.extend_from_slice(t.as_bytes());

    steps.push(format!("The original offsets couldn't be reused, so I rebuilt the cross-reference table ({} objects) and the trailer.", objs.len()));
    if memchr::memmem::find(new, b"/ObjStm").is_some() {
        steps.push("Warning: some objects are packed in compressed object streams, which a rebuilt table can't index; strict readers may reject the result.".into());
    }
    match root {
        Some(r) => steps.push(format!("Document catalog (/Root) is object {r}.")),
        None => steps.push("Couldn't find the document catalog (/Root); the objects may be packed in object streams. Most viewers will still try to open it.".into()),
    }
    steps
}

fn parse(b: &[u8]) -> Option<usize> {
    std::str::from_utf8(b).ok()?.parse().ok()
}

fn s(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

// -------------------------------------------------------------------------------------- generic

/// How many leading bytes make up the fixed header of a format.
fn header_len(kind: &str) -> Option<usize> {
    Some(match kind {
        "png" | "ole" => 8,
        "gif" | "7z" | "xz" => 6,
        "rar" => 7,
        "jpeg" | "bmp" | "gzip" => 2,
        "bzip2" => 3,
        "zip" | "zstd" | "elf" | "tiff" | "pcap" | "pcapng" | "ogg" => 4,
        "wav" | "webp" => 12,
        _ => return None,
    })
}

fn generic(broken: &[u8], t: &[u8], tkind: Option<&str>, mode: Mode, header_bytes: Option<usize>) -> Result<Repaired, String> {
    let kind = tkind.unwrap_or("data");
    let hlen = header_bytes.or_else(|| header_len(kind)).ok_or_else(|| format!("don't know how long a {kind} header is; pass the number of header bytes to copy"))?;
    if hlen == 0 || hlen > t.len() {
        return Err(format!("the template is shorter than the {hlen}-byte header to copy"));
    }
    let header = &t[..hlen];
    let mut steps = vec![format!("Template is a {kind} file; copying its first {hlen} bytes ({}).", hex(header))];

    // Where does the real content start in the broken file?
    let anchor = anchor(kind, broken);
    let start = match mode {
        Mode::Replace => hlen.min(broken.len()),
        Mode::Insert => 0,
        Mode::Auto => anchor.or_else(|| window_search(broken, t, hlen)).unwrap_or(hlen.min(broken.len())),
    };
    if broken[..start.min(broken.len())] == *header {
        steps.push("The broken file already starts with this exact header; nothing to replace.".into());
    } else if start == 0 {
        steps.push("The header bytes are missing entirely: inserted them in front.".into());
    } else {
        steps.push(format!("Replaced the first {start} bytes ({}) with the template's header.", hex(&broken[..start.min(16)])));
    }
    let mut data = header.to_vec();
    data.extend_from_slice(&broken[start..]);

    if matches!(kind, "wav" | "webp") && data.len() >= 8 {
        let size = (data.len() - 8) as u32;
        data[4..8].copy_from_slice(&size.to_le_bytes());
        steps.push("Set the RIFF size field to match this file.".into());
    }
    let out_kind = util::sniff(&data).unwrap_or("data").to_string();
    if out_kind != kind {
        steps.push(format!("Warning: the result still isn't recognised as {kind}; the damage may go beyond the header."));
    }
    Ok(Repaired { data, kind: out_kind, steps })
}

/// Format-specific landmark right after the header, found in the broken file.
fn anchor(kind: &str, b: &[u8]) -> Option<usize> {
    let head = &b[..b.len().min(64)];
    match kind {
        // The first chunk is IHDR: 4-byte length, then "IHDR".
        "png" => memchr::memmem::find(head, b"IHDR").filter(|&p| p >= 4).map(|p| p - 4),
        // After FF D8 comes another marker (FF E0 JFIF, FF E1 Exif, FF DB...).
        "jpeg" => (0..head.len().saturating_sub(1)).find(|&i| head[i] == 0xff && matches!(head[i + 1], 0xe0..=0xef | 0xdb | 0xc0 | 0xc4 | 0xfe)),
        "gif" => None,
        _ => None,
    }
}

/// Find the template's post-header bytes near the start of the broken file.
fn window_search(b: &[u8], t: &[u8], hlen: usize) -> Option<usize> {
    let w = &t[hlen..(hlen + 8).min(t.len())];
    if w.len() < 4 {
        return None;
    }
    memchr::memmem::find(&b[..b.len().min(4096)], w)
}

fn hex(b: &[u8]) -> String {
    b.iter().take(16).map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tiny valid PDF with a correct classic xref table.
    fn sample_pdf(text: &str) -> Vec<u8> {
        let objs = [
            "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 100] /Contents 4 0 R >>".to_string(),
            {
                let s = format!("BT /F1 12 Tf 10 50 Td ({text}) Tj ET");
                format!("<< /Length {} >>\nstream\n{s}\nendstream", s.len())
            },
        ];
        let mut out = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n".to_vec();
        let mut offs = vec![];
        for (i, o) in objs.iter().enumerate() {
            offs.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n{o}\nendobj\n", i + 1).as_bytes());
        }
        let x = out.len();
        out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
        for o in offs {
            out.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(format!("trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{x}\n%%EOF\n", objs.len() + 1).as_bytes());
        out
    }

    #[test]
    fn missing_header_restored_exactly() {
        let good = sample_pdf("flag{x}");
        let broken = &good[15..]; // header stripped
        let r = repair(broken, Some(&good), Mode::Auto, None).unwrap();
        assert_eq!(r.data, good, "{:?}", r.steps);
    }

    #[test]
    fn garbage_header_restored_exactly() {
        let good = sample_pdf("flag{y}");
        let mut broken = good.clone();
        broken[..15].copy_from_slice(b"GARBAGE_GARBAGE");
        let r = repair(&broken, None, Mode::Auto, None).unwrap();
        assert!(r.data.starts_with(b"%PDF-1.7"));
        assert_eq!(&r.data[15..], &good[15..]);
        assert!(r.steps.iter().any(|s| s.contains("entries point at their objects")), "{:?}", r.steps);
    }

    #[test]
    fn rebuilds_xref_when_offsets_unusable() {
        let good = sample_pdf("flag{z}");
        let cut = memchr::memmem::find(&good, b"xref").unwrap();
        let broken = &good[15..cut]; // no header, no xref, no trailer
        let r = repair(broken, Some(&good), Mode::Auto, None).unwrap();
        assert!(r.data.starts_with(b"%PDF-1.4"));
        assert!(r.steps.iter().any(|s| s.contains("rebuilt the cross-reference table")));
        let sx = STARTXREF.captures_iter(&r.data).last().unwrap();
        let x: usize = parse(&sx[1]).unwrap();
        assert_eq!(&r.data[x..x + 4], b"xref");
        assert_eq!(count_landing(&r.data, &classic_entries(&r.data, x)), (4, 4));
        assert!(String::from_utf8_lossy(&r.data).contains("/Root 1 0 R"));
    }

    #[test]
    fn png_signature() {
        let good = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDRrest".to_vec();
        let r = repair(&good[8..], Some(&good), Mode::Auto, None).unwrap(); // removed
        assert_eq!(r.data, good);
        let mut zeroed = good.clone();
        zeroed[..8].fill(0);
        assert_eq!(repair(&zeroed, Some(&good), Mode::Auto, None).unwrap().data, good); // overwritten
    }
}
