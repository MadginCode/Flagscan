//! Text extraction for PDFs: maps each font's glyph codes back to characters through its
//! /ToUnicode CMap (Word, LibreOffice and most modern writers store text as glyph numbers, so the
//! raw content stream holds `<0102030405>` instead of letters), and joins kerned fragments
//! (`[(fla) -20 (g{x})] TJ`) so flags aren't split.

use regex::bytes::Regex;
use std::collections::HashMap;
use std::sync::LazyLock;

static OBJ: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?-u)(?:\A|[^0-9])(\d{1,10})\s+(\d{1,5})\s+obj\b").unwrap());
static FONTREF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?-u)/([^\s/<>\[\]()]+)\s+(\d+)\s+\d+\s+R").unwrap());
static FONTDICT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?-u)/Font\s*(?:<<(.*?)>>|(\d+)\s+\d+\s+R)").unwrap());
static TOUNI: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?-u)/ToUnicode\s+(\d+)\s+\d+\s+R").unwrap());

struct Obj<'a> {
    dict: &'a [u8],
    stream: Option<Vec<u8>>,
}

#[derive(Default, Clone)]
struct CMap {
    width: usize, // bytes per code
    map: HashMap<u32, String>,
}

fn parse_objects(d: &[u8]) -> HashMap<u32, Obj<'_>> {
    let mut objs = HashMap::new();
    let starts: Vec<(usize, u32)> = OBJ
        .captures_iter(d)
        .filter_map(|c| Some((c.get(0)?.end(), std::str::from_utf8(c.get(1)?.as_bytes()).ok()?.parse().ok()?)))
        .take(200_000)
        .collect();
    for (i, &(start, num)) in starts.iter().enumerate() {
        let end = starts.get(i + 1).map(|s| s.0).unwrap_or(d.len());
        let body = &d[start..end];
        let body = memchr::memmem::find(body, b"endobj").map(|e| &body[..e]).unwrap_or(body);
        let (dict, stream) = match memchr::memmem::find(body, b"stream") {
            Some(s) => {
                let mut b = s + 6;
                if body.get(b) == Some(&b'\r') {
                    b += 1;
                }
                if body.get(b) == Some(&b'\n') {
                    b += 1;
                }
                let e = memchr::memmem::rfind(body, b"endstream").filter(|&e| e >= b).unwrap_or(body.len());
                let dict = &body[..s];
                let filters = super::formats::pdf_filters(dict);
                (dict, super::formats::apply_pdf_filters(&body[b..e], &filters))
            }
            None => (body, None),
        };
        objs.insert(num, Obj { dict, stream });
    }
    objs
}

fn hex_bytes(h: &[u8]) -> Vec<u8> {
    let digits: Vec<u8> = h.iter().filter(|c| c.is_ascii_hexdigit()).copied().collect();
    let mut v: Vec<u8> = digits.chunks(2).map(|p| u8::from_str_radix(std::str::from_utf8(&[p[0], *p.get(1).unwrap_or(&b'0')]).unwrap_or("0"), 16).unwrap_or(0)).collect();
    if v.is_empty() {
        v.push(0);
    }
    v
}

fn be(v: &[u8]) -> u32 {
    v.iter().take(4).fold(0, |a, &b| (a << 8) | b as u32)
}

fn utf16(v: &[u8]) -> String {
    let units: Vec<u16> = v.chunks(2).map(|c| ((c[0] as u16) << 8) | *c.get(1).unwrap_or(&0) as u16).collect();
    String::from_utf16_lossy(&units)
}

fn parse_cmap(s: &[u8]) -> CMap {
    let mut cm = CMap { width: 1, ..Default::default() };
    let text = String::from_utf8_lossy(s);
    let hex_tokens = |seg: &str| -> Vec<String> {
        // tokens: <hex> or [ or ]
        let mut out = Vec::new();
        let mut chars = seg.char_indices().peekable();
        while let Some((i, c)) = chars.next() {
            match c {
                '<' => {
                    let end = seg[i..].find('>').map(|e| i + e).unwrap_or(seg.len());
                    out.push(seg[i + 1..end].to_string());
                    while chars.peek().is_some_and(|(j, _)| *j <= end) {
                        chars.next();
                    }
                }
                '[' => out.push("[".into()),
                ']' => out.push("]".into()),
                _ => {}
            }
        }
        out
    };
    let sections = |begin: &str, end: &str| -> Vec<String> {
        let mut v = Vec::new();
        let mut rest = text.as_ref();
        while let Some(b) = rest.find(begin) {
            let after = &rest[b + begin.len()..];
            let e = after.find(end).unwrap_or(after.len());
            v.push(after[..e].to_string());
            rest = &after[e..];
        }
        v
    };
    if let Some(cs) = sections("begincodespacerange", "endcodespacerange").first()
        && let Some(first) = hex_tokens(cs).first()
    {
        cm.width = (first.len() / 2).clamp(1, 4);
    }
    for sec in sections("beginbfchar", "endbfchar") {
        let t = hex_tokens(&sec);
        for p in t.chunks(2) {
            if p.len() == 2 {
                cm.map.insert(be(&hex_bytes(p[0].as_bytes())), utf16(&hex_bytes(p[1].as_bytes())));
            }
        }
    }
    for sec in sections("beginbfrange", "endbfrange") {
        let t = hex_tokens(&sec);
        let mut i = 0;
        while i + 2 < t.len() {
            let lo = be(&hex_bytes(t[i].as_bytes()));
            let hi = be(&hex_bytes(t[i + 1].as_bytes()));
            if hi < lo || hi - lo > 65536 {
                i += 3;
                continue;
            }
            if t[i + 2] == "[" {
                let mut j = i + 3;
                let mut code = lo;
                while j < t.len() && t[j] != "]" {
                    cm.map.insert(code, utf16(&hex_bytes(t[j].as_bytes())));
                    code += 1;
                    j += 1;
                }
                i = j + 1;
            } else {
                let mut dst = hex_bytes(t[i + 2].as_bytes());
                for code in lo..=hi {
                    cm.map.insert(code, utf16(&dst));
                    // increment the last byte of the destination
                    if let Some(last) = dst.last_mut() {
                        *last = last.wrapping_add(1);
                    }
                }
                i += 3;
            }
        }
    }
    cm
}

/// Content-stream tokens we care about.
enum Tok {
    Name(Vec<u8>),
    Str(Vec<u8>),
    Num(f64),
    Op(Vec<u8>),
    Open,
    Close,
}

fn tokens(s: &[u8]) -> Vec<Tok> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        match c {
            b'%' => {
                while i < s.len() && s[i] != b'\n' && s[i] != b'\r' {
                    i += 1;
                }
            }
            b'/' => {
                let st = i + 1;
                i += 1;
                while i < s.len() && !b" \t\r\n/[]()<>{}%".contains(&s[i]) {
                    i += 1;
                }
                out.push(Tok::Name(s[st..i].to_vec()));
                continue;
            }
            b'(' => {
                let mut depth = 1;
                let mut v = Vec::new();
                i += 1;
                while i < s.len() && depth > 0 {
                    let ch = s[i];
                    if ch == b'\\' && i + 1 < s.len() {
                        i += 1;
                        let e = s[i];
                        match e {
                            b'n' => v.push(b'\n'),
                            b'r' => v.push(b'\r'),
                            b't' => v.push(b'\t'),
                            b'b' => v.push(8),
                            b'f' => v.push(12),
                            b'0'..=b'7' => {
                                let mut n = (e - b'0') as u32;
                                for _ in 0..2 {
                                    if i + 1 < s.len() && (b'0'..=b'7').contains(&s[i + 1]) {
                                        i += 1;
                                        n = n * 8 + (s[i] - b'0') as u32;
                                    }
                                }
                                v.push(n as u8);
                            }
                            b'\r' | b'\n' => {}
                            _ => v.push(e),
                        }
                    } else {
                        if ch == b'(' {
                            depth += 1;
                        } else if ch == b')' {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        v.push(ch);
                    }
                    i += 1;
                }
                out.push(Tok::Str(v));
            }
            b'<' if s.get(i + 1) == Some(&b'<') => i += 1,
            b'>' if s.get(i + 1) == Some(&b'>') => i += 1,
            b'<' => {
                let st = i + 1;
                while i < s.len() && s[i] != b'>' {
                    i += 1;
                }
                let h = hex_bytes(&s[st..i.min(s.len())]);
                out.push(Tok::Str(h));
            }
            b'[' => out.push(Tok::Open),
            b']' => out.push(Tok::Close),
            c if c.is_ascii_digit() || c == b'-' || c == b'+' || c == b'.' => {
                let st = i;
                i += 1;
                while i < s.len() && (s[i].is_ascii_digit() || s[i] == b'.') {
                    i += 1;
                }
                if let Some(v) = std::str::from_utf8(&s[st..i]).ok().and_then(|t| t.parse().ok()) {
                    out.push(Tok::Num(v));
                }
                continue;
            }
            c if c.is_ascii_alphabetic() || c == b'\'' || c == b'"' || c == b'*' => {
                let st = i;
                i += 1;
                while i < s.len() && (s[i].is_ascii_alphanumeric() || s[i] == b'*' || s[i] == b'\'' || s[i] == b'"') {
                    i += 1;
                }
                out.push(Tok::Op(s[st..i].to_vec()));
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    out
}

fn decode_str(b: &[u8], cm: Option<&CMap>) -> String {
    match cm {
        Some(cm) if !cm.map.is_empty() => {
            let w = cm.width;
            b.chunks(w).map(|c| cm.map.get(&be(c)).cloned().unwrap_or_else(|| if w == 1 && c[0].is_ascii_graphic() { (c[0] as char).to_string() } else { String::new() })).collect()
        }
        _ => b.iter().map(|&c| if c.is_ascii() { c as char } else { char::from(c) }).collect(),
    }
}

fn content_text(s: &[u8], fonts: &HashMap<Vec<u8>, CMap>) -> String {
    let mut out = String::new();
    let mut font: Option<&CMap> = None;
    let mut stack: Vec<Tok> = Vec::new();
    let mut in_array = false;
    let mut array: Vec<Tok> = Vec::new();
    for t in tokens(s) {
        match t {
            Tok::Open => {
                in_array = true;
                array.clear();
            }
            Tok::Close => in_array = false,
            Tok::Op(op) => {
                match op.as_slice() {
                    b"Tf" => {
                        if let Some(Tok::Name(n)) = stack.iter().rev().find(|t| matches!(t, Tok::Name(_))) {
                            font = fonts.get(n);
                        }
                    }
                    b"Tj" | b"'" | b"\"" => {
                        if op != b"Tj" {
                            out.push('\n');
                        }
                        if let Some(Tok::Str(b)) = stack.iter().rev().find(|t| matches!(t, Tok::Str(_))) {
                            out.push_str(&decode_str(b, font));
                        }
                    }
                    b"TJ" => {
                        for t in &array {
                            match t {
                                Tok::Str(b) => out.push_str(&decode_str(b, font)),
                                Tok::Num(n) if *n < -250.0 => out.push(' '),
                                _ => {}
                            }
                        }
                        array.clear();
                    }
                    b"T*" | b"ET" => out.push('\n'),
                    b"Td" | b"TD" => {
                        let nums: Vec<f64> = stack.iter().filter_map(|t| if let Tok::Num(n) = t { Some(*n) } else { None }).collect();
                        if nums.len() >= 2 && nums[nums.len() - 1].abs() > 0.01 {
                            out.push('\n');
                        } else if !out.ends_with([' ', '\n']) && !out.is_empty() {
                            out.push(' ');
                        }
                    }
                    _ => {}
                }
                stack.clear();
            }
            other => {
                if in_array {
                    array.push(other);
                } else {
                    stack.push(other);
                }
            }
        }
    }
    out
}

/// Extract the text of every content stream. Returns None when the file has no text operators.
pub fn extract(d: &[u8]) -> Option<String> {
    let objs = parse_objects(d);
    // Font object -> CMap
    let mut font_cmap: HashMap<u32, CMap> = HashMap::new();
    for (&num, o) in &objs {
        if let Some(c) = TOUNI.captures(o.dict)
            && let Some(cid) = std::str::from_utf8(&c[1]).ok().and_then(|x| x.parse::<u32>().ok())
            && let Some(Some(s)) = objs.get(&cid).map(|x| x.stream.as_ref())
        {
            font_cmap.insert(num, parse_cmap(s));
        }
    }
    // Resource name (/F1) -> CMap. Names are usually consistent across pages; first one wins.
    let mut fonts: HashMap<Vec<u8>, CMap> = HashMap::new();
    for o in objs.values() {
        for c in FONTDICT.captures_iter(o.dict) {
            let inner: Option<&[u8]> = match (c.get(1), c.get(2)) {
                (Some(m), _) => Some(m.as_bytes()),
                (None, Some(r)) => std::str::from_utf8(r.as_bytes()).ok().and_then(|x| x.parse::<u32>().ok()).and_then(|n| objs.get(&n)).map(|x| x.dict),
                _ => None,
            };
            for f in FONTREF.captures_iter(inner.unwrap_or_default()) {
                if let Some(num) = std::str::from_utf8(&f[2]).ok().and_then(|x| x.parse::<u32>().ok())
                    && let Some(cm) = font_cmap.get(&num)
                {
                    fonts.entry(f[1].to_vec()).or_insert_with(|| cm.clone());
                }
            }
        }
    }
    // Content streams, in object order (close enough to page order for searching).
    let mut nums: Vec<&u32> = objs.keys().collect();
    nums.sort();
    let mut text = String::new();
    for n in nums {
        let Some(s) = &objs[n].stream else { continue };
        if memchr::memmem::find(s, b"BT").is_none() || (memchr::memmem::find(s, b"Tj").is_none() && memchr::memmem::find(s, b"TJ").is_none()) {
            continue;
        }
        text.push_str(&content_text(s, &fonts));
        text.push('\n');
    }
    let t = text.trim();
    (!t.is_empty()).then(|| t.to_string())
}

#[cfg(test)]
mod tests {
    #[test]
    fn cmap_and_kerning() {
        let cmap = b"/CIDInit /ProcSet findresource begin 12 dict begin begincmap 1 begincodespacerange <00> <FF> endcodespacerange 2 beginbfchar <01> <0066> <02> <006C> endbfchar 1 beginbfrange <03> <05> <0061> endbfrange endcmap";
        let content = b"BT /F1 12 Tf <0102> Tj [(\\141) -20 <0304>] TJ ET";
        let pdf = [
            b"%PDF-1.4\n1 0 obj << /Type /Page /Resources << /Font << /F1 2 0 R >> >> /Contents 4 0 R >> endobj\n".to_vec(),
            b"2 0 obj << /Type /Font /ToUnicode 3 0 R >> endobj\n".to_vec(),
            format!("3 0 obj << /Length {} >> stream\n", cmap.len()).into_bytes(),
            cmap.to_vec(),
            b"\nendstream endobj\n".to_vec(),
            format!("4 0 obj << /Length {} >> stream\n", content.len()).into_bytes(),
            content.to_vec(),
            b"\nendstream endobj\n".to_vec(),
        ]
        .concat();
        // <01><02> -> "fl", (a) literal -> "a", <03><04> -> "ab"
        assert_eq!(super::extract(&pdf).unwrap(), "flaab");
    }
}
