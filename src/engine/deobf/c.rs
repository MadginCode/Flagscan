//! C / C++ deobfuscator working on tokens: expands obfuscating macros, renames scrambled
//! identifiers from how they are used, decodes \x-escaped strings and byte arrays, folds
//! constant arithmetic, straightens inverted ifs, marks well-known crypto constants, and
//! re-indents the result (through clang-format when it is installed).

use super::Output;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug, PartialEq)]
enum Tk {
    Pp(String),
    Id(String),
    Num(String),
    Str(String),
    Chr(String),
    P(String),
    Comment(String),
}

impl Tk {
    fn text(&self) -> &str {
        match self {
            Tk::Pp(s) | Tk::Id(s) | Tk::Num(s) | Tk::Str(s) | Tk::Chr(s) | Tk::P(s) | Tk::Comment(s) => s,
        }
    }
    fn is_p(&self, p: &str) -> bool {
        matches!(self, Tk::P(s) if s == p)
    }
    fn is_id(&self, p: &str) -> bool {
        matches!(self, Tk::Id(s) if s == p)
    }
}

const KEYWORDS: &[&str] = &[
    "auto", "break", "case", "char", "const", "continue", "default", "do", "double", "else", "enum", "extern",
    "float", "for", "goto", "if", "inline", "int", "long", "register", "restrict", "return", "short", "signed",
    "sizeof", "static", "struct", "switch", "typedef", "union", "unsigned", "void", "volatile", "while", "bool",
    "_Bool", "class", "namespace", "template", "typename", "public", "private", "protected", "virtual", "new",
    "delete", "this", "true", "false", "nullptr", "using", "operator", "try", "catch", "throw", "constexpr",
];
const TYPES: &[&str] = &[
    "char", "short", "int", "long", "float", "double", "void", "signed", "unsigned", "const", "static", "volatile",
    "bool", "_Bool", "size_t", "ssize_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t", "int16_t",
    "int32_t", "int64_t", "uintptr_t", "BYTE", "DWORD", "WORD", "FILE", "register", "extern", "struct", "auto",
];
const PUNCTS: &[&str] = &[
    "...", ">>=", "<<=", "->", "++", "--", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "+=", "-=", "*=", "/=",
    "%=", "&=", "|=", "^=", "##", "::",
];

fn tokenize(src: &str) -> Vec<Tk> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut line_start = true;
    while i < b.len() {
        let c = b[i];
        if c == b'\n' {
            line_start = true;
            i += 1;
            continue;
        }
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b'#' && line_start {
            let start = i;
            while i < b.len() && b[i] != b'\n' {
                if b[i] == b'\\' && i + 1 < b.len() && b[i + 1] == b'\n' {
                    i += 2;
                    continue;
                }
                i += 1;
            }
            out.push(Tk::Pp(src[start..i].replace("\\\n", " ").trim().to_string()));
            continue;
        }
        line_start = false;
        if c == b'/' && b.get(i + 1) == Some(&b'/') {
            let start = i;
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            out.push(Tk::Comment(src[start..i].to_string()));
            continue;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'*') {
            let start = i;
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(b.len());
            out.push(Tk::Comment(src[start..i].to_string()));
            continue;
        }
        if c == b'"' || c == b'\'' {
            let start = i;
            i += 1;
            while i < b.len() && b[i] != c && b[i] != b'\n' {
                if b[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            i = (i + 1).min(b.len());
            let s = src[start..i].to_string();
            // Attach an encoding prefix (L"..", u8"..") lexed as an identifier just before.
            if let Some(Tk::Id(p)) = out.last()
                && matches!(p.as_str(), "L" | "u" | "U" | "u8")
            {
                let p = p.clone();
                out.pop();
                out.push(if c == b'"' { Tk::Str(p + &s) } else { Tk::Chr(p + &s) });
            } else {
                out.push(if c == b'"' { Tk::Str(s) } else { Tk::Chr(s) });
            }
            continue;
        }
        if c.is_ascii_digit() || (c == b'.' && b.get(i + 1).is_some_and(|d| d.is_ascii_digit())) {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'.' || ((b[i] == b'+' || b[i] == b'-') && matches!(b[i - 1], b'e' | b'E' | b'p' | b'P') && !src[start..i].starts_with("0x"))) {
                i += 1;
            }
            out.push(Tk::Num(src[start..i].to_string()));
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' || c >= 0x80 {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] >= 0x80) {
                i += 1;
            }
            out.push(Tk::Id(src[start..i].to_string()));
            continue;
        }
        if let Some(p) = PUNCTS.iter().find(|p| src[i..].starts_with(*p)) {
            out.push(Tk::P(p.to_string()));
            i += p.len();
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(Tk::P(ch.to_string()));
        i += ch.len_utf8();
    }
    out
}

pub fn obfuscated(name: &str) -> bool {
    let core = name.trim_matches('_');
    if core.is_empty() {
        return name.len() >= 2;
    }
    let only = |set: &str| core.chars().all(|c| set.contains(c));
    (only("Il1|") && core.len() >= 3)
        || (only("O0Q") && core.len() >= 3)
        || (only("Il1O0") && core.len() >= 4)
        || (name.starts_with("_0x") && name.len() > 4 && name[3..].chars().all(|c| c.is_ascii_hexdigit()))
}

// ------------------------------------------------------------------------------------- macros

struct Macro {
    params: Option<Vec<String>>,
    body: Vec<Tk>,
}

/// Expand macros that exist to obfuscate (scrambled names, keyword/punctuation aliases, token
/// pasting); keep ordinary ones like `#define SIZE 64`.
fn expand_macros(tokens: Vec<Tk>, notes: &mut Vec<String>) -> Vec<Tk> {
    let mut macros: HashMap<String, Macro> = HashMap::new();
    let mut rest = Vec::new();
    let mut expanded_names = Vec::new();
    for t in tokens {
        if let Tk::Pp(line) = &t
            && let Some(def) = line.strip_prefix('#').map(str::trim_start).and_then(|l| l.strip_prefix("define"))
            && def.starts_with([' ', '\t'])
        {
            let def = def.trim_start();
            let name_end = def.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(def.len());
            let name = def[..name_end].to_string();
            let after = &def[name_end..];
            let (params, body_src) = if let Some(stripped) = after.strip_prefix('(') {
                let close = stripped.find(')').unwrap_or(stripped.len());
                let ps = stripped[..close].split(',').map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect();
                (Some(ps), stripped.get(close + 1..).unwrap_or(""))
            } else {
                (None, after)
            };
            let body = tokenize(body_src);
            let simple = !body.is_empty() && body.iter().all(|b| matches!(b, Tk::P(_)) || matches!(b, Tk::Id(s) if KEYWORDS.contains(&s.as_str()) || TYPES.contains(&s.as_str())));
            let pasting = body.iter().any(|b| b.is_p("##") || b.is_p("#"));
            if obfuscated(&name) || simple || pasting {
                expanded_names.push(name.clone());
                macros.insert(name, Macro { params, body });
                continue;
            }
        }
        rest.push(t);
    }
    if macros.is_empty() {
        return rest;
    }
    let mut budget = 2_000_000usize;
    let out = expand(&rest, &macros, &HashSet::new(), &mut budget, 0);
    notes.push(format!(
        "Expanded {} obfuscating macro(s){}",
        expanded_names.len(),
        if expanded_names.len() <= 6 {
            format!(
                ": {}",
                expanded_names
                    .iter()
                    .map(|n| {
                        let m = &macros[n];
                        let body: Vec<&str> = m.body.iter().map(Tk::text).collect();
                        format!("{n} = {}", body.join(" "))
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        } else {
            String::new()
        }
    ));
    out
}

fn expand(tokens: &[Tk], macros: &HashMap<String, Macro>, hide: &HashSet<String>, budget: &mut usize, depth: usize) -> Vec<Tk> {
    let mut out = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        let t = &tokens[i];
        let Tk::Id(name) = t else {
            out.push(t.clone());
            i += 1;
            continue;
        };
        let Some(m) = macros.get(name).filter(|_| !hide.contains(name) && depth < 64 && *budget > 0) else {
            out.push(t.clone());
            i += 1;
            continue;
        };
        let mut hide2 = hide.clone();
        hide2.insert(name.clone());
        match &m.params {
            None => {
                *budget = budget.saturating_sub(m.body.len());
                out.extend(expand(&m.body, macros, &hide2, budget, depth + 1));
                i += 1;
            }
            Some(params) => {
                if !tokens.get(i + 1).is_some_and(|t| t.is_p("(")) {
                    out.push(t.clone());
                    i += 1;
                    continue;
                }
                // Collect arguments, splitting on top-level commas.
                let mut args: Vec<Vec<Tk>> = vec![vec![]];
                let mut j = i + 2;
                let mut depth_p = 1;
                while j < tokens.len() {
                    let tj = &tokens[j];
                    if tj.is_p("(") {
                        depth_p += 1;
                    } else if tj.is_p(")") {
                        depth_p -= 1;
                        if depth_p == 0 {
                            break;
                        }
                    } else if tj.is_p(",") && depth_p == 1 {
                        args.push(vec![]);
                        j += 1;
                        continue;
                    }
                    args.last_mut().unwrap().push(tj.clone());
                    j += 1;
                }
                if params.is_empty() && args.len() == 1 && args[0].is_empty() {
                    args.clear();
                }
                let body = substitute(&m.body, params, &args, macros, hide, budget, depth);
                *budget = budget.saturating_sub(body.len());
                out.extend(expand(&body, macros, &hide2, budget, depth + 1));
                i = j + 1;
            }
        }
    }
    out
}

fn substitute(body: &[Tk], params: &[String], args: &[Vec<Tk>], macros: &HashMap<String, Macro>, hide: &HashSet<String>, budget: &mut usize, depth: usize) -> Vec<Tk> {
    let arg_of = |t: &Tk| -> Option<&Vec<Tk>> {
        if let Tk::Id(s) = t {
            params.iter().position(|p| p == s).and_then(|k| args.get(k))
        } else {
            None
        }
    };
    let mut out: Vec<Tk> = Vec::new();
    let mut k = 0;
    while k < body.len() {
        let t = &body[k];
        if t.is_p("#") && k + 1 < body.len() && let Some(a) = arg_of(&body[k + 1]) {
            let s: Vec<&str> = a.iter().map(Tk::text).collect();
            out.push(Tk::Str(format!("\"{}\"", s.join(" ").replace('\\', "\\\\").replace('"', "\\\""))));
            k += 2;
            continue;
        }
        if t.is_p("##") {
            // Paste the previous output token with the next (raw) operand.
            let right: Vec<Tk> = match body.get(k + 1) {
                Some(n) => arg_of(n).cloned().unwrap_or_else(|| vec![n.clone()]),
                None => vec![],
            };
            if let (Some(left), Some(first)) = (out.pop(), right.first()) {
                let joined = format!("{}{}", left.text(), first.text());
                out.extend(tokenize(&joined));
                out.extend(right.into_iter().skip(1));
            }
            k += 2;
            continue;
        }
        if let Some(a) = arg_of(t) {
            let pasted = body.get(k + 1).is_some_and(|n| n.is_p("##"));
            if pasted {
                out.extend(a.iter().cloned());
            } else {
                out.extend(expand(a, macros, hide, budget, depth + 1));
            }
        } else {
            out.push(t.clone());
        }
        k += 1;
    }
    out
}

// ------------------------------------------------------------------------- literals and folding

fn unescape(body: &str) -> Option<Vec<u8>> {
    let b = body.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' {
            out.push(b[i]);
            i += 1;
            continue;
        }
        i += 1;
        let c = *b.get(i)?;
        i += 1;
        out.push(match c {
            b'n' => b'\n',
            b't' => b'\t',
            b'r' => b'\r',
            b'0'..=b'7' => {
                let mut v = (c - b'0') as u32;
                for _ in 0..2 {
                    match b.get(i) {
                        Some(d @ b'0'..=b'7') => {
                            v = v * 8 + (d - b'0') as u32;
                            i += 1;
                        }
                        _ => break,
                    }
                }
                v as u8
            }
            b'x' => {
                let start = i;
                while i < b.len() && b[i].is_ascii_hexdigit() {
                    i += 1;
                }
                u32::from_str_radix(&body[start..i], 16).ok().filter(|v| *v <= 0xff)? as u8
            }
            b'a' => 7,
            b'b' => 8,
            b'f' => 12,
            b'v' => 11,
            b'e' => 27,
            b'\\' | b'\'' | b'"' | b'?' => c,
            _ => return None,
        });
    }
    Some(out)
}

fn escape(bytes: &[u8], quote: u8) -> String {
    let mut s = String::new();
    for &c in bytes {
        match c {
            b'\n' => s.push_str("\\n"),
            b'\t' => s.push_str("\\t"),
            b'\r' => s.push_str("\\r"),
            b'\\' => s.push_str("\\\\"),
            c if c == quote => {
                s.push('\\');
                s.push(c as char);
            }
            0x20..=0x7e => s.push(c as char),
            c => s.push_str(&format!("\\x{c:02x}")),
        }
    }
    s
}

fn printable(b: &[u8]) -> bool {
    b.iter().all(|&c| (0x20..0x7f).contains(&c) || matches!(c, b'\n' | b'\t' | b'\r'))
}

/// Turn "\x66\x6c" strings and '\x66' chars into readable literals; merge "a" "b".
fn decode_literals(tokens: &mut Vec<Tk>, stats: &mut HashMap<&'static str, usize>) {
    let mut out: Vec<Tk> = Vec::with_capacity(tokens.len());
    for t in tokens.drain(..) {
        match &t {
            Tk::Str(s) if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 => {
                let body = &s[1..s.len() - 1];
                let Some(bytes) = unescape(body) else {
                    out.push(t);
                    continue;
                };
                let decoded = if printable(&bytes) { format!("\"{}\"", escape(&bytes, b'"')) } else { s.clone() };
                if decoded != *s {
                    *stats.entry("strings").or_default() += 1;
                }
                if let Some(Tk::Str(prev)) = out.last_mut()
                    && prev.starts_with('"')
                    && decoded.starts_with('"')
                {
                    // "ab" "cd" -> "abcd"
                    prev.pop();
                    prev.push_str(&decoded[1..]);
                    *stats.entry("strings").or_default() += 1;
                } else {
                    out.push(Tk::Str(decoded));
                }
            }
            Tk::Chr(s) if s.starts_with('\'') && s.len() >= 3 => {
                match unescape(&s[1..s.len() - 1]) {
                    Some(b) if b.len() == 1 && (0x20..0x7f).contains(&b[0]) && b[0] != b'\\' && b[0] != b'\'' => {
                        let n = format!("'{}'", b[0] as char);
                        if n != *s {
                            *stats.entry("strings").or_default() += 1;
                        }
                        out.push(Tk::Chr(n));
                    }
                    _ => out.push(t),
                }
            }
            _ => out.push(t),
        }
    }
    *tokens = out;
}

fn num_value(t: &Tk) -> Option<(i128, bool, bool)> {
    // (value, written in hex, has U/L suffix)
    match t {
        Tk::Num(s) => {
            let lower = s.to_ascii_lowercase();
            let digits = lower.trim_end_matches(['u', 'l']);
            let suffix = digits.len() != lower.len();
            if let Some(h) = digits.strip_prefix("0x") {
                i128::from_str_radix(h, 16).ok().map(|v| (v, true, suffix))
            } else if digits.len() > 1 && digits.starts_with('0') && digits.chars().all(|c| c.is_ascii_digit()) {
                i128::from_str_radix(&digits[1..], 8).ok().map(|v| (v, false, suffix))
            } else {
                digits.parse::<i128>().ok().map(|v| (v, false, suffix))
            }
        }
        Tk::Chr(s) if s.starts_with('\'') => unescape(&s[1..s.len() - 1]).filter(|b| b.len() == 1).map(|b| (b[0] as i128, false, false)),
        _ => None,
    }
}

/// Evaluate a token run made only of integer literals and operators (C precedence).
fn eval_expr(toks: &[Tk]) -> Option<i128> {
    struct P<'a> {
        t: &'a [Tk],
        i: usize,
    }
    impl P<'_> {
        fn peek(&self) -> Option<&Tk> {
            self.t.get(self.i)
        }
        fn prec(op: &str) -> Option<u8> {
            Some(match op {
                "|" => 1,
                "^" => 2,
                "&" => 3,
                "<<" | ">>" => 5,
                "+" | "-" => 6,
                "*" | "/" | "%" => 7,
                _ => return None,
            })
        }
        fn unary(&mut self) -> Option<i128> {
            let t = self.peek()?.clone();
            self.i += 1;
            match &t {
                Tk::P(p) if p == "-" => self.unary().map(|v| -v),
                Tk::P(p) if p == "+" => self.unary(),
                Tk::P(p) if p == "~" => self.unary().map(|v| !v),
                Tk::P(p) if p == "(" => {
                    let v = self.binary(0)?;
                    if !self.peek()?.is_p(")") {
                        return None;
                    }
                    self.i += 1;
                    Some(v)
                }
                _ => num_value(&t).map(|v| v.0),
            }
        }
        fn binary(&mut self, min: u8) -> Option<i128> {
            let mut lhs = self.unary()?;
            while let Some(Tk::P(op)) = self.peek() {
                let Some(p) = Self::prec(op) else { break };
                if p < min {
                    break;
                }
                let op = op.clone();
                self.i += 1;
                let rhs = self.binary(p + 1)?;
                lhs = match op.as_str() {
                    "+" => lhs.checked_add(rhs)?,
                    "-" => lhs.checked_sub(rhs)?,
                    "*" => lhs.checked_mul(rhs)?,
                    "/" if rhs != 0 => lhs / rhs,
                    "%" if rhs != 0 => lhs % rhs,
                    "<<" if (0..64).contains(&rhs) => lhs.checked_shl(rhs as u32)?,
                    ">>" if (0..64).contains(&rhs) => lhs >> rhs,
                    "&" => lhs & rhs,
                    "|" => lhs | rhs,
                    "^" => lhs ^ rhs,
                    _ => return None,
                };
            }
            Some(lhs)
        }
    }
    let mut p = P { t: toks, i: 0 };
    let v = p.binary(0)?;
    (p.i == toks.len()).then_some(v)
}

/// Fold parenthesised constant arithmetic like (0x6d^0x61) or (193-193) into a literal.
fn fold_constants(tokens: &mut Vec<Tk>, stats: &mut HashMap<&'static str, usize>) {
    let ops = ["+", "-", "*", "/", "%", "<<", ">>", "&", "|", "^", "~"];
    loop {
        let mut changed = false;
        let mut i = 0;
        while i < tokens.len() {
            if !tokens[i].is_p("(") {
                i += 1;
                continue;
            }
            // Innermost group: no nested '(' before the matching ')'.
            let Some(close) = (i + 1..tokens.len()).find(|&j| tokens[j].is_p(")") || tokens[j].is_p("(")) else { break };
            if !tokens[close].is_p(")") {
                i += 1;
                continue;
            }
            let inner = &tokens[i + 1..close];
            let pure = !inner.is_empty()
                && inner.iter().all(|t| num_value(t).is_some() || matches!(t, Tk::P(p) if ops.contains(&p.as_str())))
                && inner.iter().any(|t| matches!(t, Tk::P(_)));
            if !pure {
                i += 1;
                continue;
            }
            let Some(v) = eval_expr(inner) else {
                i += 1;
                continue;
            };
            let unsigned_or_long = inner.iter().any(|t| num_value(t).is_some_and(|x| x.2));
            if !unsigned_or_long && (v > i32::MAX as i128 || v < i32::MIN as i128) {
                i += 1; // would overflow `int` in C: leave it alone
                continue;
            }
            let hex = inner.iter().any(|t| num_value(t).is_some_and(|x| x.1)) && v >= 16;
            let lit = if hex && v >= 0 { format!("0x{v:x}") } else { v.to_string() };
            // Keep the parentheses when they belong to a call, cast or keyword: f(3), if (1).
            let keep = i > 0 && matches!(&tokens[i - 1], Tk::Id(k) if !matches!(k.as_str(), "return" | "case")) || i > 0 && (tokens[i - 1].is_p(")") || tokens[i - 1].is_p("]"));
            let mut repl = Vec::new();
            if keep {
                repl.push(Tk::P("(".into()));
            }
            if v < 0 && !keep {
                repl.extend([Tk::P("(".into()), Tk::Num(lit), Tk::P(")".into())]);
            } else {
                repl.push(Tk::Num(lit));
            }
            if keep {
                repl.push(Tk::P(")".into()));
            }
            let same = repl.len() == close - i + 1 && repl.iter().zip(&tokens[i..=close]).all(|(a, b)| a == b);
            if same {
                i += 1;
                continue;
            }
            tokens.splice(i..=close, repl);
            *stats.entry("folded").or_default() += 1;
            changed = true;
        }
        if !changed {
            break;
        }
    }
}

fn matching(tokens: &[Tk], open: usize, o: &str, c: &str) -> Option<usize> {
    let mut d = 0;
    for (j, t) in tokens.iter().enumerate().skip(open) {
        if t.is_p(o) {
            d += 1;
        } else if t.is_p(c) {
            d -= 1;
            if d == 0 {
                return Some(j);
            }
        }
    }
    None
}

/// `if (!(x)) {} else {...}` -> `if (x) {...}` and `if (x) {} else {...}` -> `if (!(x)) {...}`.
fn straighten_ifs(tokens: &mut Vec<Tk>, stats: &mut HashMap<&'static str, usize>) {
    let mut i = 0;
    while i + 1 < tokens.len() {
        if !(tokens[i].is_id("if") && tokens[i + 1].is_p("(")) {
            i += 1;
            continue;
        }
        let Some(cp) = matching(tokens, i + 1, "(", ")") else { break };
        let empty_then = tokens.get(cp + 1).is_some_and(|t| t.is_p("{")) && tokens.get(cp + 2).is_some_and(|t| t.is_p("}")) && tokens.get(cp + 3).is_some_and(|t| t.is_id("else"));
        if !empty_then {
            i += 1;
            continue;
        }
        let cond: Vec<Tk> = tokens[i + 2..cp].to_vec();
        // Is the whole condition `! ( inner )` ?
        let negated = cond.first().is_some_and(|t| t.is_p("!")) && cond.get(1).is_some_and(|t| t.is_p("(")) && matching(&cond, 1, "(", ")") == Some(cond.len() - 1);
        let new_cond: Vec<Tk> = if negated {
            cond[2..cond.len() - 1].to_vec()
        } else {
            let mut v = vec![Tk::P("!".into()), Tk::P("(".into())];
            v.extend(cond);
            v.push(Tk::P(")".into()));
            v
        };
        let mut repl = vec![Tk::Id("if".into()), Tk::P("(".into())];
        repl.extend(new_cond);
        repl.push(Tk::P(")".into()));
        tokens.splice(i..=cp + 3, repl); // drops `{ } else`
        *stats.entry("ifs").or_default() += 1;
        i += 1;
    }
}

// --------------------------------------------------------------------------------- renaming

const CRYPTO: &[(u64, &str)] = &[
    (0x9E3779B9, "TEA/XTEA delta (golden ratio)"),
    (0x61C88647, "TEA delta, negated"),
    (0x67452301, "MD5/SHA-1 initial state"),
    (0xEFCDAB89, "MD5/SHA-1 initial state"),
    (0x98BADCFE, "MD5/SHA-1 initial state"),
    (0x10325476, "MD5/SHA-1 initial state"),
    (0xC3D2E1F0, "SHA-1 initial state"),
    (0x6A09E667, "SHA-256 initial state"),
    (0xBB67AE85, "SHA-256 initial state"),
    (0x428A2F98, "SHA-256 round constant"),
    (0x5A827999, "SHA-1 round constant"),
    (0xD76AA478, "MD5 round constant"),
    (0xEDB88320, "CRC-32 polynomial (reversed)"),
    (0x04C11DB7, "CRC-32 polynomial"),
    (0x811C9DC5, "FNV-1a offset basis"),
    (0x01000193, "FNV-1a prime"),
    (0x5BD1E995, "MurmurHash2 constant"),
    (0x41C64E6D, "glibc rand() LCG multiplier (1103515245)"),
    (0x0019660D, "LCG multiplier (1664525)"),
    (0x3C6EF372, "Salsa20/ChaCha constant"),
    (0x61707865, "Salsa20/ChaCha constant 'expa'"),
];

#[derive(Default, Clone)]
struct Info {
    kind: &'static str,        // function, param, var, field, label
    ty: Vec<String>,           // type tokens before the name
    array: bool,
    pointer: bool,
    init_str: bool,
    init_list: bool,
    init_num: Option<i128>,
    counter: bool,
    func_body: Option<(usize, usize)>,
    param_index: Option<(String, usize)>,
}

fn is_type_token(t: &Tk, typedefs: &HashSet<String>) -> bool {
    matches!(t, Tk::Id(s) if TYPES.contains(&s.as_str()) || typedefs.contains(s))
}

fn analyze(tokens: &[Tk]) -> HashMap<String, Info> {
    let mut info: HashMap<String, Info> = HashMap::new();
    let mut typedefs: HashSet<String> = HashSet::new();
    for w in tokens.windows(3) {
        if w[0].is_id("typedef")
            && let Tk::Id(_) = &w[1]
        {
            // the typedef name is the last identifier before ';' (handled loosely)
        }
    }
    let mut i = 0;
    let mut brace = 0i32;
    let mut kinds: Vec<bool> = Vec::new(); // true = struct/union body
    while i < tokens.len() {
        match &tokens[i] {
            Tk::P(p) if p == "{" => {
                brace += 1;
                let is_struct = (i >= 1 && (tokens[i - 1].is_id("struct") || tokens[i - 1].is_id("union")))
                    || (i >= 2 && (tokens[i - 2].is_id("struct") || tokens[i - 2].is_id("union")));
                kinds.push(is_struct);
            }
            Tk::P(p) if p == "}" => {
                brace -= 1;
                kinds.pop();
            }
            Tk::Id(s) if s == "typedef" => {
                if let Some(end) = (i..tokens.len()).find(|&j| tokens[j].is_p(";"))
                    && let Some(Tk::Id(n)) = tokens[..end].iter().rev().find(|t| matches!(t, Tk::Id(_)))
                {
                    typedefs.insert(n.clone());
                }
            }
            Tk::Id(name) if !KEYWORDS.contains(&name.as_str()) && !TYPES.contains(&name.as_str()) => {
                let prev = if i > 0 { Some(&tokens[i - 1]) } else { None };
                let next = tokens.get(i + 1);
                if prev.is_some_and(|p| p.is_id("struct") || p.is_id("union") || p.is_id("enum")) {
                    info.entry(name.clone()).or_insert(Info { kind: "struct", ..Default::default() });
                    i += 1;
                    continue;
                }
                // field declared inside a struct body
                if kinds.last() == Some(&true) && next.is_some_and(|t| t.is_p(";") || t.is_p(",") || t.is_p("[")) {
                    let size = if next.is_some_and(|t| t.is_p("[")) { tokens.get(i + 2).and_then(num_value).map(|v| v.0) } else { None };
                    info.entry(name.clone()).or_insert(Info { kind: "field", array: size.is_some(), init_num: size, ..Default::default() });
                    i += 1;
                    continue;
                }
                // member access
                if prev.is_some_and(|p| p.is_p(".") || p.is_p("->")) {
                    info.entry(name.clone()).or_insert(Info { kind: "field", ..Default::default() });
                    i += 1;
                    continue;
                }
                let typed_before = {
                    let mut k = i;
                    let mut ty = Vec::new();
                    let mut ptr = false;
                    while k > 0 {
                        let t = &tokens[k - 1];
                        if t.is_p("*") {
                            ptr = true;
                            k -= 1;
                            continue;
                        }
                        if is_type_token(t, &typedefs) {
                            ty.insert(0, t.text().to_string());
                            k -= 1;
                            continue;
                        }
                        break;
                    }
                    (!ty.is_empty()).then_some((ty, ptr))
                };
                // function definition / declaration at file scope
                if brace == 0 && next.is_some_and(|t| t.is_p("(")) && typed_before.is_some() {
                    let close = matching(tokens, i + 1, "(", ")").unwrap_or(i + 1);
                    let body = if tokens.get(close + 1).is_some_and(|t| t.is_p("{")) { matching(tokens, close + 1, "{", "}").map(|e| (close + 1, e)) } else { None };
                    let e = info.entry(name.clone()).or_default();
                    e.kind = "function";
                    if body.is_some() {
                        e.func_body = body;
                    }
                    // parameters: last identifier of each comma-separated chunk
                    let mut idx = 0;
                    let mut chunk_start = i + 2;
                    let mut d = 0;
                    for j in i + 2..=close {
                        let t = &tokens[j];
                        if t.is_p("(") || t.is_p("[") {
                            d += 1;
                        }
                        if (t.is_p(")") || t.is_p("]")) && j != close {
                            d -= 1;
                        }
                        if (t.is_p(",") && d == 0) || j == close {
                            let chunk = &tokens[chunk_start..j];
                            let name_pos = chunk.iter().rposition(|t| matches!(t, Tk::Id(s) if !TYPES.contains(&s.as_str()) && !KEYWORDS.contains(&s.as_str()) && !typedefs.contains(s)));
                            if let Some(np) = name_pos {
                                let pname = chunk[np].text().to_string();
                                let ty: Vec<String> = chunk[..np].iter().filter(|t| matches!(t, Tk::Id(_))).map(|t| t.text().to_string()).collect();
                                let pe = info.entry(pname).or_default();
                                if pe.kind.is_empty() {
                                    pe.kind = "param";
                                    pe.ty = ty;
                                    pe.pointer = chunk[..np].iter().any(|t| t.is_p("*"));
                                    pe.array = chunk.get(np + 1).is_some_and(|t| t.is_p("["));
                                    pe.param_index = Some((name.clone(), idx));
                                }
                            }
                            idx += 1;
                            chunk_start = j + 1;
                        }
                    }
                    i = close + 1;
                    continue;
                }
                // variable declaration
                if let Some((ty, ptr)) = typed_before
                    && next.is_some_and(|t| t.is_p("=") || t.is_p(";") || t.is_p(",") || t.is_p("[") || t.is_p(")"))
                {
                    let e = info.entry(name.clone()).or_default();
                    if e.kind.is_empty() {
                        e.kind = "var";
                        e.ty = ty;
                        e.pointer = ptr;
                        e.array = next.is_some_and(|t| t.is_p("["));
                        let mut k = i + 1;
                        if e.array {
                            k = matching(tokens, i + 1, "[", "]").map(|x| x + 1).unwrap_or(k);
                        }
                        if tokens.get(k).is_some_and(|t| t.is_p("=")) {
                            match tokens.get(k + 1) {
                                Some(Tk::Str(_)) => e.init_str = true,
                                Some(t) if t.is_p("{") => e.init_list = true,
                                Some(t) => e.init_num = num_value(t).map(|v| v.0),
                                None => {}
                            }
                        }
                        // for ( int i = 0; ...
                        let mut back = i;
                        while back > 0 && is_type_token(&tokens[back - 1], &typedefs) {
                            back -= 1;
                        }
                        if back >= 2 && tokens[back - 1].is_p("(") && tokens[back - 2].is_id("for") {
                            e.counter = true;
                        }
                    }
                }
                // for ( i = 0; ...  with an earlier declaration
                if i >= 2 && tokens[i - 1].is_p("(") && tokens[i - 2].is_id("for") && next.is_some_and(|t| t.is_p("=")) {
                    info.entry(name.clone()).or_default().counter = true;
                }
                if next.is_some_and(|t| t.is_p(":")) && prev.is_some_and(|p| p.is_p(";") || p.is_p("{") || p.is_p("}")) {
                    info.entry(name.clone()).or_insert(Info { kind: "label", ..Default::default() });
                }
            }
            _ => {}
        }
        i += 1;
    }
    info
}

fn function_role(tokens: &[Tk], body: (usize, usize), name: &str) -> &'static str {
    let b = &tokens[body.0..=body.1];
    let has = |s: &str| b.iter().any(|t| t.text() == s);
    let has_num = |v: i128| b.iter().any(|t| num_value(t).is_some_and(|x| x.0 == v));
    if has_num(0x9E3779B9) || has_num(0x61C88647) {
        return if b.windows(2).any(|w| w[0].is_p("-=") && matches!(&w[1], Tk::Id(_))) && !b.iter().any(|t| t.is_p("+=")) { "tea_decrypt" } else { "tea_encrypt" };
    }
    if has_num(0xEDB88320) || has_num(0x04C11DB7) {
        return "crc32";
    }
    if has_num(0x67452301) || has_num(0x6A09E667) {
        return "hash_init";
    }
    if has("main") && name == "main" {
        return "main";
    }
    if has("fgets") || has("scanf") || has("getline") || has("read") || has("gets") {
        return "read_input";
    }
    let has_loop = has("for") || has("while");
    if has("^") && has_loop {
        if has("return") && b.windows(2).any(|w| w[0].is_id("return") && num_value(&w[1]).is_some_and(|v| v.0 == 0 || v.0 == 1)) {
            return "check";
        }
        return "xor_data";
    }
    if has("strcmp") || has("memcmp") || has("strncmp") {
        return "check";
    }
    if has_loop && b.windows(2).any(|w| w[0].is_p("%") && num_value(&w[1]).is_some_and(|v| v.0 == 256)) {
        return "rc4_init";
    }
    if b.windows(2).any(|w| w[0].is_p("%") && num_value(&w[1]).is_some_and(|v| v.0 == 256)) && b.iter().filter(|t| t.is_p("=")).count() >= 4 {
        return "rc4_next_byte";
    }
    if b.iter().any(|t| t.is_id(name)) {
        return "recurse";
    }
    if has("printf") || has("puts") {
        return "show";
    }
    if has("return") && b.windows(2).any(|w| w[0].is_id("return") && num_value(&w[1]).is_some_and(|v| v.0 == 0 || v.0 == 1)) {
        return "check";
    }
    if has("+=") && has_loop && b.windows(3).any(|w| w[0].is_id("return") && matches!(w[1], Tk::Id(_)) && w[2].is_p(";")) {
        return "compute_score";
    }
    "func"
}

const FIELD: char = '\u{1}';

/// Struct members live in their own namespace in C: tag them so a field and a variable that
/// share a scrambled name get separate new names.
fn tag_fields(tokens: &mut [Tk]) {
    let mut kinds: Vec<bool> = Vec::new();
    for i in 0..tokens.len() {
        if tokens[i].is_p("{") {
            let is_struct = (i >= 1 && (tokens[i - 1].is_id("struct") || tokens[i - 1].is_id("union")))
                || (i >= 2 && (tokens[i - 2].is_id("struct") || tokens[i - 2].is_id("union")));
            kinds.push(is_struct);
        } else if tokens[i].is_p("}") {
            kinds.pop();
        }
        let member = i > 0 && (tokens[i - 1].is_p(".") || tokens[i - 1].is_p("->"));
        let decl = kinds.last() == Some(&true) && tokens.get(i + 1).is_some_and(|t| t.is_p(";") || t.is_p(",") || t.is_p("["));
        if (member || decl)
            && let Tk::Id(n) = &mut tokens[i]
            && !KEYWORDS.contains(&n.as_str())
            && !TYPES.contains(&n.as_str())
        {
            n.insert(0, FIELD);
        }
    }
}

fn rename(tokens: &mut [Tk], rename_all: bool) -> Vec<(String, String, String)> {
    tag_fields(tokens);
    let info = analyze(tokens);
    let all: HashSet<String> = tokens.iter().filter_map(|t| if let Tk::Id(s) = t { Some(s.clone()) } else { None }).collect();
    let mut candidates: Vec<String> = all
        .iter()
        .filter(|n| !KEYWORDS.contains(&n.as_str()) && !TYPES.contains(&n.as_str()) && n.as_str() != "main")
        .filter(|n| obfuscated(n.trim_start_matches(FIELD)) || (rename_all && info.contains_key(*n) && n.trim_start_matches(FIELD).len() <= 2))
        .cloned()
        .collect();
    let rank = |n: &String| match info.get(n).map(|i| i.kind) {
        Some("function") => 0,
        Some("param") => 1,
        Some("var") => 2,
        _ => 3,
    };
    candidates.sort_by_key(|n| (rank(n), n.clone()));

    // Usage facts: `X[i % N]` (repeating key), compared with != / == (expected), etc.
    let mut key_like = HashSet::new();
    let mut compared = HashSet::new();
    let mut sum_like = HashSet::new();
    let mut incremented = HashSet::new();
    for (j, t) in tokens.iter().enumerate() {
        if let Tk::Id(n) = t {
            if tokens.get(j + 1).is_some_and(|t| t.is_p("[")) && let Some(close) = matching(tokens, j + 1, "[", "]") && close > j + 3 && matches!(tokens[j + 2], Tk::Id(_)) && tokens[j + 3].is_p("%") {
                key_like.insert(n.clone());
            }
            if (j > 0 && (tokens[j - 1].is_p("!=") || tokens[j - 1].is_p("=="))) || tokens.get(j + 1).is_some_and(|t| t.is_p("!=") || t.is_p("==")) {
                compared.insert(n.clone());
            }
            if tokens.get(j + 1).is_some_and(|t| t.is_p("+=")) {
                sum_like.insert(n.clone());
            }
            if tokens.get(j + 1).is_some_and(|t| t.is_p("++")) || (j > 0 && tokens[j - 1].is_p("++")) {
                incremented.insert(n.clone());
            }
        }
    }
    let zero_init: HashSet<String> = tokens
        .windows(3)
        .filter(|w| matches!(&w[0], Tk::Id(_)) && w[1].is_p("=") && num_value(&w[2]).is_some_and(|v| v.0 == 0))
        .map(|w| w[0].text().to_string())
        .collect();
    let delta_vars: HashSet<String> = info.iter().filter(|(_, i)| i.init_num.is_some_and(|v| v == 0x9E3779B9 || v == 0x61C88647)).map(|(n, _)| n.clone()).collect();

    let mut taken: HashSet<String> = all.iter().filter(|n| !candidates.contains(n)).cloned().collect();
    taken.extend(KEYWORDS.iter().map(|s| s.to_string()));
    taken.extend(["printf", "puts", "strlen", "memcpy", "memset", "strcmp", "exit", "malloc", "free", "read", "write"].iter().map(|s| s.to_string()));
    let mut mapping: Vec<(String, String, String)> = Vec::new();
    let mut map: HashMap<String, String> = HashMap::new();
    let counters = ["i", "j", "k", "idx", "n"];
    for old in &candidates {
        let inf = info.get(old).cloned().unwrap_or_default();
        let ty = inf.ty.join(" ");
        let chary = ty.contains("char") || ty.contains("uint8_t") || ty.contains("BYTE");
        let base: String = match inf.kind {
            "function" => inf.func_body.map(|b| function_role(tokens, b, old)).unwrap_or("func").to_string(),
            "param" => {
                if key_like.contains(old) || ty.contains("const") && inf.array && ty.contains("32") {
                    "key".into()
                } else if chary && inf.pointer {
                    "str".into()
                } else if inf.array && ty.contains("32") {
                    "block".into()
                } else if inf.array || inf.pointer {
                    "data".into()
                } else if ty.contains("size_t") {
                    "len".into()
                } else {
                    "n".into()
                }
            }
            "field" if inf.array && inf.init_num == Some(256) => "sbox".into(),
            "field" if inf.array => "table".into(),
            "field" => "field".into(),
            "struct" => "state".into(),
            "label" => "label".into(),
            _ => {
                if inf.counter {
                    counters.iter().find(|c| !taken.contains(**c)).map(|c| c.to_string()).unwrap_or_else(|| "i".into())
                } else if delta_vars.contains(old) {
                    "delta".into()
                } else if key_like.contains(old) {
                    "key".into()
                } else if inf.array && chary && inf.init_list && compared.contains(old) {
                    "expected".into()
                } else if inf.array && chary && inf.init_str {
                    "text".into()
                } else if inf.array && chary {
                    "buf".into()
                } else if inf.array && inf.init_list {
                    "table".into()
                } else if inf.array {
                    "arr".into()
                } else if inf.pointer && chary {
                    "str".into()
                } else if sum_like.contains(old) && (inf.init_num == Some(0) || zero_init.contains(old)) {
                    if delta_vars.iter().any(|d| tokens.windows(3).any(|w| w[0].is_id(old) && w[1].is_p("+=") && w[2].is_id(d))) { "sum".into() } else { "total".into() }
                } else if incremented.contains(old) && zero_init.contains(old) && !inf.pointer {
                    "count".into()
                } else if ty.contains("size_t") {
                    "len".into()
                } else if ty.contains("32") || ty.contains("64") {
                    "word".into()
                } else {
                    "var".into()
                }
            }
        };
        let mut new = base.clone();
        let mut k = 2;
        while taken.contains(&new) {
            new = format!("{base}{k}");
            k += 1;
        }
        taken.insert(new.clone());
        map.insert(old.clone(), new.clone());
        mapping.push((old.trim_start_matches(FIELD).to_string(), new, if inf.kind.is_empty() { "identifier".into() } else { inf.kind.to_string() }));
    }
    for t in tokens.iter_mut() {
        if let Tk::Id(s) = t {
            if let Some(n) = map.get(s) {
                *s = n.clone();
            } else if s.starts_with(FIELD) {
                *s = s.trim_start_matches(FIELD).to_string();
            }
        }
    }
    mapping
}

/// Comment byte arrays that spell text, and well-known crypto constants.
fn annotate(tokens: &mut Vec<Tk>, behaviour: &mut Vec<String>) {
    let mut out = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        let t = tokens[i].clone();
        if t.is_p("{")
            && i > 0
            && tokens[i - 1].is_p("=")
            && let Some(close) = matching(tokens, i, "{", "}")
        {
            let inner = &tokens[i + 1..close];
            let vals: Vec<i128> = inner.iter().filter(|t| !t.is_p(",")).filter_map(num_value).map(|v| v.0).collect();
            let all_lits = inner.iter().all(|t| t.is_p(",") || num_value(t).is_some());
            out.extend_from_slice(&tokens[i..=close]);
            if all_lits && vals.len() >= 4 && vals.iter().all(|v| (0..=255).contains(v)) {
                let bytes: Vec<u8> = vals.iter().map(|v| *v as u8).collect();
                if vals.starts_with(&[0x63, 0x7c, 0x77, 0x7b]) {
                    out.push(Tk::Comment("/* AES S-box */".into()));
                    behaviour.push("contains the AES S-box".into());
                } else if bytes.iter().filter(|b| (0x20..0x7f).contains(*b)).count() * 10 >= bytes.len() * 8 {
                    out.push(Tk::Comment(format!("/* \"{}\" */", escape(&bytes, b'"').replace("*/", "*\\/"))));
                }
            }
            i = close + 1;
            continue;
        }
        out.push(t.clone());
        if let Some((v, _, _)) = num_value(&t)
            && matches!(t, Tk::Num(_))
            && let Some((_, what)) = CRYPTO.iter().find(|(c, _)| *c as i128 == v)
        {
            out.push(Tk::Comment(format!("/* {what} */")));
            let b = format!("uses {what}");
            if !behaviour.contains(&b) {
                behaviour.push(b);
            }
        }
        i += 1;
    }
    *tokens = out;
}

// ------------------------------------------------------------------------------- formatting

fn format_tokens(tokens: &[Tk]) -> String {
    let mut s = String::new();
    let mut indent = 0usize;
    let mut paren = 0i32;
    let mut at_line_start = true;
    let mut prev: Option<&Tk> = None;
    let mut case_label = false;
    let newline = |s: &mut String, indent: usize, at: &mut bool| {
        while s.ends_with(' ') {
            s.pop();
        }
        if !s.is_empty() && !s.ends_with('\n') {
            s.push('\n');
        }
        s.push_str(&"    ".repeat(indent));
        *at = true;
    };
    let unary_ctx = |p: Option<&Tk>| match p {
        None => true,
        Some(Tk::P(x)) => !matches!(x.as_str(), ")" | "]" | "++" | "--"),
        Some(Tk::Id(x)) => KEYWORDS.contains(&x.as_str()) && !matches!(x.as_str(), "this" | "true" | "false" | "nullptr") || TYPES.contains(&x.as_str()),
        _ => false,
    };
    for (idx, t) in tokens.iter().enumerate() {
        match t {
            Tk::Pp(line) => {
                newline(&mut s, 0, &mut at_line_start);
                while s.ends_with(' ') {
                    s.pop();
                }
                s.push_str(line);
                newline(&mut s, indent, &mut at_line_start);
                prev = None;
                continue;
            }
            Tk::Comment(c) => {
                if !at_line_start {
                    s.push(' ');
                }
                s.push_str(c);
                if c.starts_with("//") {
                    newline(&mut s, indent, &mut at_line_start);
                } else {
                    s.push(' ');
                    at_line_start = false;
                }
                continue;
            }
            Tk::P(p) if p == "{" => {
                if !at_line_start && !s.ends_with(' ') {
                    s.push(' ');
                }
                s.push('{');
                // keep short initializer lists on one line
                let close = matching(tokens, idx, "{", "}");
                let is_init = prev.is_some_and(|p| p.is_p("=") || p.is_p(",") || p.is_p("{") || p.is_p("(") || p.is_p("return"));
                if is_init {
                    paren += 1000; // treat like parentheses: no newlines inside
                    let _ = close;
                    prev = Some(t);
                    at_line_start = false;
                    continue;
                }
                indent += 1;
                newline(&mut s, indent, &mut at_line_start);
                prev = Some(t);
                continue;
            }
            Tk::P(p) if p == "}" => {
                if paren >= 1000 {
                    paren -= 1000;
                    while s.ends_with(' ') {
                        s.pop();
                    }
                    s.push('}');
                    prev = Some(t);
                    at_line_start = false;
                    continue;
                }
                indent = indent.saturating_sub(1);
                newline(&mut s, indent, &mut at_line_start);
                s.push('}');
                at_line_start = false;
                let next = tokens.get(idx + 1);
                let glue = next.is_some_and(|n| n.is_p(";") || n.is_p(",") || n.is_p(")") || n.is_id("else") || n.is_id("while"));
                if glue {
                    if next.is_some_and(|n| n.is_id("else") || n.is_id("while")) {
                        s.push(' ');
                    }
                } else {
                    newline(&mut s, indent, &mut at_line_start);
                }
                prev = Some(t);
                continue;
            }
            Tk::P(p) if p == ";" => {
                while s.ends_with(' ') {
                    s.pop();
                }
                s.push(';');
                at_line_start = false;
                if paren == 0 {
                    newline(&mut s, indent, &mut at_line_start);
                } else {
                    s.push(' ');
                }
                prev = Some(t);
                continue;
            }
            Tk::P(p) if p == ":" && case_label && paren == 0 => {
                while s.ends_with(' ') {
                    s.pop();
                }
                s.push(':');
                case_label = false;
                newline(&mut s, indent, &mut at_line_start);
                prev = Some(t);
                continue;
            }
            _ => {}
        }
        if t.is_id("case") || t.is_id("default") {
            case_label = true;
        }
        let text = t.text();
        let space_before = match (prev, t) {
            (None, _) => false,
            _ if at_line_start => false,
            (Some(p), Tk::P(x)) if matches!(x.as_str(), ")" | "]" | "," | "." | "->" | "++" | "--") => {
                // postfix ++/-- binds to the left; prefix keeps a space after operators
                if (x == "++" || x == "--") && unary_ctx(Some(p)) { !matches!(p, Tk::P(q) if q == "(" || q == "[") } else { false }
            }
            (Some(Tk::P(p)), _) if matches!(p.as_str(), "(" | "[" | "." | "->" | "!" | "~") => false,
            (Some(Tk::P(p)), _) if matches!(p.as_str(), "++" | "--") => false,
            (Some(p), Tk::P(x)) if x == "(" => matches!(p, Tk::Id(k) if matches!(k.as_str(), "if" | "for" | "while" | "switch" | "return" | "sizeof" | "case") ) || matches!(p, Tk::P(q) if !matches!(q.as_str(), "(" | "[" | "!" | "~" | "*" | "&" | "-" | ")")) || matches!(p, Tk::P(q) if q == ")" ) && false,
            (Some(p), Tk::P(x)) if x == "[" => !matches!(p, Tk::Id(_) | Tk::P(_)) || matches!(p, Tk::P(q) if q == "=" || q == ","),
            (Some(Tk::P(p)), _) if matches!(p.as_str(), "*" | "&" | "-" | "+") => {
                // unary operator if the token before it can't end an operand
                let before = if idx >= 2 { tokens.get(idx - 2) } else { None };
                !unary_ctx(before)
            }
            _ => true,
        };
        if space_before && !s.ends_with(' ') && !s.ends_with('\n') {
            s.push(' ');
        }
        s.push_str(text);
        at_line_start = false;
        if t.is_p("(") || t.is_p("[") {
            paren += 1;
        } else if (t.is_p(")") || t.is_p("]")) && paren > 0 {
            paren -= 1;
        }
        if matches!(t, Tk::P(x) if x == ",") {
            s.push(' ');
        }
        prev = Some(t);
    }
    let mut out: String = s.lines().map(|l| l.trim_end()).collect::<Vec<_>>().join("\n");
    out.push('\n');
    // collapse runs of blank lines
    while out.contains("\n\n\n") {
        out = out.replace("\n\n\n", "\n\n");
    }
    out
}

fn clang_format(code: &str) -> Option<String> {
    if std::env::var_os("FLAGSCAN_NO_CLANG_FORMAT").is_some() {
        return None;
    }
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new("clang-format")
        .arg("--style={BasedOnStyle: LLVM, IndentWidth: 4, ColumnLimit: 110, AllowShortIfStatementsOnASingleLine: false, SortIncludes: false}")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    child.stdin.take()?.write_all(code.as_bytes()).ok()?;
    let out = super::wait_with_timeout(child, std::time::Duration::from_secs(15))?;
    (out.status.success() && !out.stdout.is_empty()).then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Try every byte-array constant against every string constant (repeating-key XOR) and against
/// single-byte keys, and report results that read as text. Checkers usually look like
/// `(in[i] ^ KEY[i % n]) != EXPECTED[i]`, so this often prints the flag directly.
fn xor_hints(tokens: &[Tk]) -> Vec<String> {
    let mut arrays: Vec<Vec<u8>> = Vec::new();
    let mut keys: Vec<Vec<u8>> = Vec::new();
    for (i, t) in tokens.iter().enumerate() {
        if t.is_p("{") && i > 0 && tokens[i - 1].is_p("=") && let Some(close) = matching(tokens, i, "{", "}") {
            let inner = &tokens[i + 1..close];
            if inner.iter().all(|t| t.is_p(",") || num_value(t).is_some()) {
                let v: Vec<i128> = inner.iter().filter_map(num_value).map(|v| v.0).collect();
                if v.len() >= 6 && v.iter().all(|x| (0..=255).contains(x)) {
                    arrays.push(v.iter().map(|x| *x as u8).collect());
                }
            }
        }
        if let Tk::Str(s) = t && s.starts_with('"') && let Some(b) = unescape(&s[1..s.len() - 1]) && !b.is_empty() && b.len() <= 64 {
            keys.push(b);
        }
    }
    let readable = |b: &[u8]| b.iter().all(|c| (0x20..0x7f).contains(c)) && b.iter().filter(|c| c.is_ascii_alphanumeric() || **c == b'_' || **c == b'{' || **c == b'}').count() * 10 >= b.len() * 8;
    let mut out = Vec::new();
    for a in &arrays {
        if readable(a) {
            continue; // already shown as a comment
        }
        let mut found = false;
        for k in &keys {
            let x: Vec<u8> = a.iter().enumerate().map(|(i, c)| c ^ k[i % k.len()]).collect();
            if readable(&x) {
                out.push(format!("byte array XOR \"{}\" = \"{}\"", escape(k, b'"'), escape(&x, b'"')));
                found = true;
            }
        }
        if !found {
            for k in 1..=255u8 {
                let x: Vec<u8> = a.iter().map(|c| c ^ k).collect();
                if readable(&x) && x.contains(&b'{') {
                    out.push(format!("byte array XOR 0x{k:02x} = \"{}\"", escape(&x, b'"')));
                }
            }
        }
    }
    out.truncate(10);
    out
}

pub fn deobfuscate(src: &str, rename_all: bool) -> Output {
    let mut summary = Vec::new();
    let mut behaviour = Vec::new();
    let mut stats: HashMap<&'static str, usize> = HashMap::new();
    let mut tokens = tokenize(src);
    tokens = expand_macros(tokens, &mut summary);
    decode_literals(&mut tokens, &mut stats);
    fold_constants(&mut tokens, &mut stats);
    straighten_ifs(&mut tokens, &mut stats);
    let renames = rename(&mut tokens, rename_all);
    annotate(&mut tokens, &mut behaviour);
    let hints = xor_hints(&tokens);
    for (j, t) in tokens.iter().enumerate() {
        if let Tk::Id(n) = t {
            match n.as_str() {
                "fgets" | "scanf" | "gets" | "getline" | "read" => push_once(&mut behaviour, "reads input from the user"),
                "strcmp" | "strncmp" | "memcmp" => push_once(&mut behaviour, "compares strings/buffers (look at what it compares against)"),
                "system" | "execve" | "popen" => push_once(&mut behaviour, "runs shell commands"),
                "socket" | "connect" => push_once(&mut behaviour, "opens a network connection"),
                "srand" => push_once(&mut behaviour, "seeds rand() (outputs are predictable if the seed is known)"),
                "ptrace" => push_once(&mut behaviour, "calls ptrace (anti-debugging check)"),
                _ => {}
            }
        }
        if t.is_p("^") && tokens[..j].iter().rev().take(60).any(|x| x.is_id("for") || x.is_id("while")) {
            push_once(&mut behaviour, "XORs data in a loop");
        }
    }
    if let Some(n) = stats.get("strings") {
        summary.push(format!("Decoded {n} escaped string/char literals into readable text"));
    }
    if let Some(n) = stats.get("folded") {
        summary.push(format!("Computed {n} constant expressions like (0x6d^0x61)"));
    }
    if let Some(n) = stats.get("ifs") {
        summary.push(format!("Straightened {n} inverted if statements"));
    }
    if !renames.is_empty() {
        summary.push(format!("Renamed {} scrambled identifiers (guessed from how they are used)", renames.len()));
    }
    for h in hints {
        behaviour.insert(0, format!("decoded: {h}"));
    }
    let mut code = format_tokens(&tokens);
    if let Some(pretty) = clang_format(&code) {
        code = pretty;
        summary.push("Formatted with clang-format".into());
    }
    Output { language: "c".into(), code, summary, behaviour, renames, warnings: vec![] }
}

fn push_once(v: &mut Vec<String>, s: &str) {
    if !v.iter().any(|x| x == s) {
        v.push(s.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macros_strings_folding() {
        let src = "#define IIl int\n#define lI1(a,b) a##b\nIIl IlIl = (0x6d^0x61);\nchar *IlII = \"\\x66\\x6c\\x61\\x67\";\nlI1(pri,ntf)(\"%d\", IlIl);";
        let out = deobfuscate(src, false);
        assert!(out.code.contains("int"), "{}", out.code);
        assert!(out.code.contains("printf("), "{}", out.code);
        assert!(out.code.contains("0xc") || out.code.contains("12"), "{}", out.code);
        assert!(out.code.contains("\"flag\""), "{}", out.code);
        assert!(!out.code.contains("IlIl"), "{}", out.code);
    }

    #[test]
    fn inverted_if() {
        let mut t = tokenize("if (!(a == b)) { } else { x(); }");
        let mut st = HashMap::new();
        straighten_ifs(&mut t, &mut st);
        let s: Vec<&str> = t.iter().map(Tk::text).collect();
        assert_eq!(s.join(" "), "if ( a == b ) { x ( ) ; }");
    }

    #[test]
    fn keep_call_parens() {
        let mut t = tokenize("f(1+2); y = (3*4) + g((5));");
        let mut st = HashMap::new();
        fold_constants(&mut t, &mut st);
        let s: Vec<&str> = t.iter().map(Tk::text).collect();
        assert_eq!(s.join(" "), "f ( 3 ) ; y = 12 + g ( ( 5 ) ) ;");
    }
}
