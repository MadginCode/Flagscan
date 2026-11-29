//! Hamming-code decoding of 0/1 strings, the way CTF challenges use it: (7,4), (15,11) and
//! (31,26), optionally extended with an overall parity bit (SECDED: 8,4 / 16,11 / 32,26), with the
//! parity bits at the power-of-two positions or grouped before/after the data. Single-bit errors
//! in a block are corrected. Data bits are joined and read as bytes, MSB first.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// Parity at positions 1, 2, 4, 8... (p1 p2 d1 p3 d2 d3 d4)
    Positional,
    /// Data first, then parity (d1 d2 d3 d4 p1 p2 p3)
    DataFirst,
    /// Parity first, then data (p1 p2 p3 d1 d2 d3 d4)
    ParityFirst,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Extra {
    None,
    /// Overall parity bit after the block
    End,
    /// Overall parity bit before the block
    Start,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Variant {
    pub r: u32,
    pub layout: Layout,
    pub extra: Extra,
}

impl Variant {
    pub fn n(&self) -> usize {
        (1usize << self.r) - 1
    }
    pub fn k(&self) -> usize {
        self.n() - self.r as usize
    }
    pub fn block(&self) -> usize {
        self.n() + usize::from(self.extra != Extra::None)
    }
    pub fn name(&self) -> String {
        let (n, k) = if self.extra == Extra::None { (self.n(), self.k()) } else { (self.n() + 1, self.k()) };
        let lay = match self.layout {
            Layout::Positional => "",
            Layout::DataFirst => ", data first",
            Layout::ParityFirst => ", parity first",
        };
        let ext = match self.extra {
            Extra::None => "",
            Extra::End => ", parity bit last",
            Extra::Start => ", parity bit first",
        };
        format!("hamming({n},{k}{lay}{ext})")
    }
}

pub struct Decoded {
    pub data: Vec<u8>,
    pub corrected: usize,
    pub uncorrectable: usize,
    pub blocks: usize,
}

/// Decode a sequence of bits (each 0 or 1). Trailing bits that don't fill a block are ignored.
pub fn decode(bits: &[u8], v: Variant) -> Decoded {
    let n = v.n();
    let k = v.k();
    let r = v.r as usize;
    let mut data_bits = Vec::with_capacity(bits.len() / v.block() * k);
    let (mut corrected, mut uncorrectable) = (0, 0);
    let mut pos = vec![0u8; n + 1]; // 1-indexed positional block
    let blocks = bits.len() / v.block();
    for blk in bits.chunks_exact(v.block()) {
        let (body, overall) = match v.extra {
            Extra::None => (blk, None),
            Extra::End => (&blk[..n], Some(blk[n])),
            Extra::Start => (&blk[1..], Some(blk[0])),
        };
        // Put the bits into the positional layout.
        match v.layout {
            Layout::Positional => pos[1..].copy_from_slice(body),
            Layout::DataFirst | Layout::ParityFirst => {
                let (data, par) = if v.layout == Layout::DataFirst { (&body[..k], &body[k..]) } else { (&body[r..], &body[..r]) };
                let (mut di, mut pi) = (0, 0);
                for (p, slot) in pos.iter_mut().enumerate().skip(1) {
                    if p.is_power_of_two() {
                        *slot = par[pi];
                        pi += 1;
                    } else {
                        *slot = data[di];
                        di += 1;
                    }
                }
            }
        }
        let syndrome = (1..=n).filter(|&p| pos[p] == 1).fold(0usize, |a, p| a ^ p);
        match overall {
            None => {
                if syndrome != 0 {
                    pos[syndrome] ^= 1;
                    corrected += 1;
                }
            }
            Some(p0) => {
                let odd = (pos[1..].iter().filter(|&&b| b == 1).count() + p0 as usize) % 2 == 1;
                match (syndrome != 0, odd) {
                    (true, true) => {
                        pos[syndrome] ^= 1;
                        corrected += 1;
                    }
                    (true, false) => uncorrectable += 1,
                    (false, true) => corrected += 1, // the overall parity bit itself flipped
                    (false, false) => {}
                }
            }
        }
        data_bits.extend((1..=n).filter(|p| !p.is_power_of_two()).map(|p| pos[p]));
    }
    let data = data_bits.chunks_exact(8).map(|c| c.iter().fold(0u8, |a, &b| (a << 1) | b)).collect();
    Decoded { data, corrected, uncorrectable, blocks }
}

/// All variants worth trying for this many bits; a consistent group size (bits written in
/// groups of 7, 8, 15...) narrows it to the matching block size.
pub fn variants(nbits: usize, group: Option<usize>) -> Vec<Variant> {
    let mut out = Vec::new();
    for r in 3..=5u32 {
        for extra in [Extra::None, Extra::End, Extra::Start] {
            for layout in [Layout::Positional, Layout::DataFirst, Layout::ParityFirst] {
                let v = Variant { r, layout, extra };
                if nbits.is_multiple_of(v.block()) && nbits / v.block() * v.k() >= 32 && group.is_none_or(|g| g == v.block()) {
                    out.push(v);
                }
            }
        }
    }
    out
}

/// Parse a 0/1 run (separators allowed) into bits and an optional uniform group size.
pub fn parse_bits(s: &[u8]) -> (Vec<u8>, Option<usize>) {
    let bits: Vec<u8> = s.iter().filter(|b| matches!(b, b'0' | b'1')).map(|b| b - b'0').collect();
    let groups: Vec<usize> = s.split(|b| !matches!(b, b'0' | b'1')).filter(|g| !g.is_empty()).map(|g| g.len()).collect();
    let group = (groups.len() >= 3 && groups.iter().all(|&g| g == groups[0])).then(|| groups[0]);
    (bits, group)
}

/// Decode a 0/1 run with every plausible variant and return the readable results, best first.
pub fn candidates(s: &[u8]) -> Vec<(String, Vec<u8>)> {
    let (bits, group) = parse_bits(s);
    let mut found: Vec<(usize, String, Vec<u8>)> = Vec::new();
    for v in variants(bits.len(), group) {
        let mut d = decode(&bits, v);
        while d.data.last() == Some(&0) {
            d.data.pop(); // zero padding in the last block
        }
        if d.uncorrectable > 0 || !readable(&d.data) {
            continue;
        }
        if found.iter().any(|f| f.2 == d.data) {
            continue;
        }
        let note = match d.corrected {
            0 => String::new(),
            1 => " (1 bit error corrected)".into(),
            c => format!(" ({c} bit errors corrected in {} blocks)", d.blocks),
        };
        found.push((d.corrected, format!("{}{note}", v.name()), d.data));
    }
    found.sort_by_key(|f| f.0);
    found.into_iter().take(3).map(|(_, l, d)| (l, d)).collect()
}

/// How codewords are packed into a binary file.
#[derive(Clone, Copy, Debug)]
enum Pack {
    /// One continuous bit stream (bits of each byte MSB-first, or LSB-first).
    Stream { lsb: bool },
    /// One codeword per byte / 16-bit / 32-bit word, with one spare bit (at the top or bottom).
    Word { bytes: usize, little: bool, pad_top: bool },
}

impl Pack {
    fn describe(&self) -> String {
        match *self {
            Pack::Stream { lsb } => format!("packed bit stream{}", if lsb { ", LSB first" } else { "" }),
            Pack::Word { bytes: 1, pad_top, .. } => format!("one codeword per byte, {} bit unused", if pad_top { "top" } else { "bottom" }),
            Pack::Word { bytes, little, pad_top } => {
                format!("one codeword per {}-bit {}-endian word, {} bit unused", bytes * 8, if little { "little" } else { "big" }, if pad_top { "top" } else { "bottom" })
            }
        }
    }

    /// Codeword bits for at most `max_bits` input bits' worth of the file.
    fn bits(&self, d: &[u8], max_codewords: usize, block: usize) -> Vec<u8> {
        match *self {
            Pack::Stream { lsb } => {
                let need = (max_codewords.saturating_mul(block)).div_ceil(8).min(d.len());
                d[..need].iter().flat_map(|&b| (0..8).map(move |i| if lsb { (b >> i) & 1 } else { (b >> (7 - i)) & 1 })).collect()
            }
            Pack::Word { bytes, little, pad_top } => {
                let w = bytes * 8;
                d.chunks_exact(bytes)
                    .take(max_codewords)
                    .flat_map(|c| {
                        let v = c.iter().enumerate().fold(0u64, |a, (i, &b)| if little { a | (b as u64) << (8 * i) } else { (a << 8) | b as u64 });
                        let cw = if pad_top { v & ((1u64 << (w - 1)) - 1) } else { v >> 1 };
                        (0..w - 1).rev().map(move |i| ((cw >> i) & 1) as u8)
                    })
                    .collect()
            }
        }
    }
}

/// Try a binary file as Hamming-coded data (the coded bits of another file). Only decodes in
/// full when the first blocks already come out as a known file type or readable text.
pub fn binary_candidates(d: &[u8]) -> Vec<(String, Vec<u8>)> {
    if d.len() < 64 {
        return vec![];
    }
    let mut tries: Vec<(Pack, Variant)> = Vec::new();
    for lsb in [false, true] {
        for r in 3..=5u32 {
            for extra in [Extra::None, Extra::End, Extra::Start] {
                for layout in [Layout::Positional, Layout::DataFirst, Layout::ParityFirst] {
                    tries.push((Pack::Stream { lsb }, Variant { r, layout, extra }));
                }
            }
        }
    }
    for (bytes, r) in [(1usize, 3u32), (2, 4), (4, 5)] {
        for little in if bytes == 1 { vec![false] } else { vec![false, true] } {
            for pad_top in [true, false] {
                for layout in [Layout::Positional, Layout::DataFirst, Layout::ParityFirst] {
                    tries.push((Pack::Word { bytes, little, pad_top }, Variant { r, layout, extra: Extra::None }));
                }
            }
        }
    }
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    for (pack, v) in tries {
        // Enough codewords for 48 output bytes.
        let probe = (48 * 8usize).div_ceil(v.k()) + 1;
        let head = decode(&pack.bits(d, probe, v.block()), v);
        if head.uncorrectable > 0 || head.data.len() < 32 {
            continue;
        }
        let kind = super::util::sniff(&head.data);
        let printable = head.data.iter().filter(|&&b| (0x20..0x7f).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t')).count();
        if kind.is_none() && printable * 4 < head.data.len() * 3 {
            continue;
        }
        let full = decode(&pack.bits(d, usize::MAX, v.block()), v);
        if full.uncorrectable * 20 > full.blocks || out.iter().any(|o| o.1 == full.data) {
            continue;
        }
        let label = format!(
            "{} ({}; {} of {} blocks had a bit corrected)",
            v.name(),
            pack.describe(),
            full.corrected,
            full.blocks
        );
        out.push((label, full.data));
        if out.len() >= 2 {
            break;
        }
    }
    out
}

fn readable(d: &[u8]) -> bool {
    d.len() >= 4 && d.iter().filter(|&&b| (0x20..0x7f).contains(&b) || b == b'\n' || b == b'\t' || b == b'\r').count() * 100 >= d.len() * 95
}

/// Encode bytes (for tests and the example generator).
pub fn encode(data: &[u8], v: Variant) -> Vec<u8> {
    let n = v.n();
    let k = v.k();
    let r = v.r as usize;
    let mut bits: Vec<u8> = data.iter().flat_map(|b| (0..8).rev().map(move |i| (b >> i) & 1)).collect();
    while !bits.len().is_multiple_of(k) {
        bits.push(0);
    }
    let mut out = Vec::new();
    for chunk in bits.chunks(k) {
        let mut pos = vec![0u8; n + 1];
        let mut di = 0;
        for (p, slot) in pos.iter_mut().enumerate().skip(1) {
            if !p.is_power_of_two() {
                *slot = chunk[di];
                di += 1;
            }
        }
        for j in 0..r {
            let pp = 1 << j;
            pos[pp] = (1..=n).filter(|&p| p & pp != 0 && p != pp).fold(0, |a, p| a ^ pos[p]);
        }
        let body: Vec<u8> = match v.layout {
            Layout::Positional => pos[1..].to_vec(),
            Layout::DataFirst | Layout::ParityFirst => {
                let data: Vec<u8> = (1..=n).filter(|p| !p.is_power_of_two()).map(|p| pos[p]).collect();
                let par: Vec<u8> = (0..r).map(|j| pos[1 << j]).collect();
                if v.layout == Layout::DataFirst { [data, par].concat() } else { [par, data].concat() }
            }
        };
        let overall = body.iter().fold(0, |a, b| a ^ b);
        match v.extra {
            Extra::None => out.extend(body),
            Extra::End => {
                out.extend(body);
                out.push(overall);
            }
            Extra::Start => {
                out.push(overall);
                out.extend(body);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(bits: &[u8]) -> String {
        bits.iter().map(|b| (b'0' + b) as char).collect()
    }

    #[test]
    fn known_74_vector() {
        // Wikipedia: data 1011 -> codeword 0110011 (p1 p2 d1 p3 d2 d3 d4)
        let v = Variant { r: 3, layout: Layout::Positional, extra: Extra::None };
        let mut bits = vec![0, 1, 1, 0, 0, 1, 1, 0, 1, 1, 0, 0, 1, 1];
        let d = decode(&bits, v);
        assert_eq!(d.data, vec![0b1011_1011]);
        bits[4] ^= 1;
        bits[9] ^= 1;
        let d = decode(&bits, v);
        assert_eq!((d.data[0], d.corrected), (0b1011_1011, 2));
    }

    #[test]
    fn round_trip_all_variants_with_errors() {
        let msg = b"flag{h4mm1ng_d1st4nc3_1s_3}";
        for r in 3..=5 {
            for extra in [Extra::None, Extra::End, Extra::Start] {
                for layout in [Layout::Positional, Layout::DataFirst, Layout::ParityFirst] {
                    let v = Variant { r, layout, extra };
                    let mut bits = encode(msg, v);
                    // one flipped bit in every other block
                    for (i, blk) in bits.chunks_mut(v.block()).enumerate() {
                        if i % 2 == 0 {
                            blk[(i * 3) % v.block()] ^= 1;
                        }
                    }
                    let text = s(&bits);
                    let c = candidates(text.as_bytes());
                    assert!(c.iter().any(|(_, d)| d.starts_with(msg)), "{} gave {:?}", v.name(), c.iter().map(|x| String::from_utf8_lossy(&x.1).into_owned()).collect::<Vec<_>>());
                }
            }
        }
    }

    #[test]
    fn binary_words_with_errors() {
        // (15,11) codewords in 16-bit big-endian words, top bit random, one error per block.
        let msg = b"%PDF-1.7\n%\xe2\xe3 hello world, this is a test document body with enough text";
        let v = Variant { r: 4, layout: Layout::Positional, extra: Extra::None };
        let bits = encode(msg, v);
        let mut file = Vec::new();
        for (i, cw) in bits.chunks(15).enumerate() {
            let mut w: u16 = cw.iter().fold(0, |a, &b| (a << 1) | b as u16);
            w ^= 1 << (i % 15);
            w |= ((i as u16).wrapping_mul(7919) & 1) << 15;
            file.extend(w.to_be_bytes());
        }
        let c = binary_candidates(&file);
        assert!(!c.is_empty() && c[0].1.starts_with(msg), "{:?}", c.iter().map(|x| &x.0).collect::<Vec<_>>());
        assert!(c[0].0.contains("16-bit big-endian"), "{}", c[0].0);
    }

    #[test]
    fn binary_stream() {
        let msg = b"PK\x03\x04 pretend zip body ........................................................";
        let v = Variant { r: 3, layout: Layout::Positional, extra: Extra::None };
        let bits = encode(msg, v);
        let bytes: Vec<u8> = bits.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |a, (i, &b)| a | b << (7 - i))).collect();
        let c = binary_candidates(&bytes);
        assert!(c.iter().any(|x| x.1.starts_with(msg)));
    }

    #[test]
    fn grouped_input() {
        let v = Variant { r: 3, layout: Layout::Positional, extra: Extra::None };
        let bits = encode(b"CTF{ok}!", v);
        let text: Vec<String> = bits.chunks(7).map(s).collect();
        let c = candidates(text.join(" ").as_bytes());
        assert_eq!(c[0].1, b"CTF{ok}!");
        assert!(c[0].0.starts_with("hamming(7,4)"));
    }

    #[test]
    fn extended_detects_double_errors() {
        let v = Variant { r: 3, layout: Layout::Positional, extra: Extra::End };
        let mut bits = encode(b"abcd", v);
        bits[0] ^= 1;
        bits[1] ^= 1;
        assert_eq!(decode(&bits, v).uncorrectable, 1);
    }
}
