//! QPACK (RFC 9204).
//!
//! The encoder only uses the static table and Huffman literals, which every decoder must
//! accept. The decoder supports the dynamic table: browsers advertise a 64 KiB table, so
//! servers do use it.

use crate::hpack::{encode_int, encode_str, huffman_encode, huffman_encoded_len};
use std::collections::VecDeque;

const ENTRY_OVERHEAD: usize = 32;

#[derive(Debug, PartialEq, Eq)]
pub struct QpackError(pub &'static str);

type Result<T> = std::result::Result<T, QpackError>;
type Field = (Vec<u8>, Vec<u8>);

/// Encode a field section (Required Insert Count = 0).
pub fn encode(headers: &[Field]) -> Vec<u8> {
    let mut out = vec![0, 0];
    for (k, v) in headers {
        let exact = STATIC.iter().position(|(n, x)| *n == &k[..] && *x == &v[..]);
        if let Some(i) = exact {
            encode_int(&mut out, 0xc0, 6, i);
            continue;
        }
        match STATIC.iter().position(|(n, _)| *n == &k[..]) {
            Some(i) => encode_int(&mut out, 0x50, 4, i),
            None => {
                let h = huffman_encoded_len(k);
                if h < k.len() {
                    encode_int(&mut out, 0x28, 3, h);
                    huffman_encode(k, &mut out);
                } else {
                    encode_int(&mut out, 0x20, 3, k.len());
                    out.extend_from_slice(k);
                }
            }
        }
        encode_str(&mut out, v);
    }
    out
}

/// Byte reader; `None` means "incomplete input".
struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn int(&mut self, prefix_bits: u8) -> Result<Option<u64>> {
        let max = (1u64 << prefix_bits) - 1;
        let Some(&first) = self.b.get(self.pos) else { return Ok(None) };
        let mut pos = self.pos + 1;
        let mut v = first as u64 & max;
        if v == max {
            let mut shift = 0;
            loop {
                let Some(&c) = self.b.get(pos) else { return Ok(None) };
                pos += 1;
                if shift > 56 {
                    return Err(QpackError("integer overflow"));
                }
                v += ((c & 0x7f) as u64) << shift;
                shift += 7;
                if c & 0x80 == 0 {
                    break;
                }
            }
        }
        self.pos = pos;
        Ok(Some(v))
    }

    /// String whose length has a `prefix_bits` prefix, preceded by the Huffman bit.
    fn string(&mut self, prefix_bits: u8) -> Result<Option<Vec<u8>>> {
        let Some(&first) = self.b.get(self.pos) else { return Ok(None) };
        let huffman = first & (1 << prefix_bits) != 0;
        let Some(len) = self.int(prefix_bits)? else { return Ok(None) };
        let len = len as usize;
        if self.b.len() - self.pos < len {
            return Ok(None);
        }
        let raw = &self.b[self.pos..self.pos + len];
        self.pos += len;
        if !huffman {
            return Ok(Some(raw.to_vec()));
        }
        octets::Octets::with_slice(raw)
            .get_huffman_decoded()
            .map(Some)
            .map_err(|_| QpackError("invalid huffman string"))
    }
}

pub struct Decoder {
    max_capacity: usize,
    capacity: usize,
    size: usize,
    /// Oldest entry first.
    entries: VecDeque<Field>,
    inserted: u64,
    /// Insert count already acknowledged to the encoder.
    acked: u64,
    /// Incomplete encoder-stream instruction.
    pending: Vec<u8>,
    /// Instructions to write on the decoder stream.
    out: Vec<u8>,
}

impl Decoder {
    pub fn new(max_capacity: usize) -> Decoder {
        Decoder {
            max_capacity,
            capacity: 0,
            size: 0,
            entries: VecDeque::new(),
            inserted: 0,
            acked: 0,
            pending: Vec::new(),
            out: Vec::new(),
        }
    }

    /// Bytes to send on the decoder stream.
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }

    pub fn cancel_stream(&mut self, stream: u64) {
        if self.max_capacity > 0 {
            encode_int(&mut self.out, 0x40, 6, stream as usize);
        }
    }

    fn set_capacity(&mut self, cap: usize) -> Result<()> {
        if cap > self.max_capacity {
            return Err(QpackError("table capacity above the limit"));
        }
        self.capacity = cap;
        self.evict(0);
        Ok(())
    }

    fn evict(&mut self, incoming: usize) {
        while self.size + incoming > self.capacity {
            let Some((k, v)) = self.entries.pop_front() else { break };
            self.size -= k.len() + v.len() + ENTRY_OVERHEAD;
        }
    }

    fn insert(&mut self, k: Vec<u8>, v: Vec<u8>) -> Result<()> {
        let n = k.len() + v.len() + ENTRY_OVERHEAD;
        if n > self.capacity {
            return Err(QpackError("entry larger than the table"));
        }
        self.evict(n);
        self.size += n;
        self.entries.push_back((k, v));
        self.inserted += 1;
        Ok(())
    }

    /// Entry by absolute index.
    fn absolute(&self, abs: u64) -> Result<&Field> {
        let first = self.inserted - self.entries.len() as u64;
        abs.checked_sub(first)
            .and_then(|i| self.entries.get(i as usize))
            .ok_or(QpackError("invalid dynamic table reference"))
    }

    /// Entry relative to `base` (0 = the entry just before it).
    fn relative(&self, base: u64, i: u64) -> Result<&Field> {
        let abs = base.checked_sub(1).and_then(|b| b.checked_sub(i));
        self.absolute(abs.ok_or(QpackError("invalid relative index"))?)
    }

    /// Process bytes of the peer's encoder stream.
    pub fn on_encoder_data(&mut self, data: &[u8]) -> Result<()> {
        self.pending.extend_from_slice(data);
        let buf = std::mem::take(&mut self.pending);
        let mut used = 0;
        while used < buf.len() {
            let mut r = Reader { b: &buf, pos: used };
            if !self.instruction(&mut r)? {
                break;
            }
            used = r.pos;
        }
        self.pending = buf[used..].to_vec();
        if self.pending.len() > 2 * self.max_capacity + 64 {
            return Err(QpackError("encoder instruction too large"));
        }
        if self.inserted > self.acked {
            encode_int(&mut self.out, 0x00, 6, (self.inserted - self.acked) as usize);
            self.acked = self.inserted;
        }
        Ok(())
    }

    /// Returns false when the instruction is incomplete.
    fn instruction(&mut self, r: &mut Reader) -> Result<bool> {
        let first = r.b[r.pos];
        if first & 0x80 != 0 {
            // Insert with name reference.
            let Some(i) = r.int(6)? else { return Ok(false) };
            let Some(v) = r.string(7)? else { return Ok(false) };
            let name = if first & 0x40 != 0 {
                static_entry(i)?.0.to_vec()
            } else {
                self.relative(self.inserted, i)?.0.clone()
            };
            self.insert(name, v)?;
        } else if first & 0x40 != 0 {
            // Insert with literal name.
            let Some(k) = r.string(5)? else { return Ok(false) };
            let Some(v) = r.string(7)? else { return Ok(false) };
            self.insert(k, v)?;
        } else if first & 0x20 != 0 {
            let Some(cap) = r.int(5)? else { return Ok(false) };
            self.set_capacity(cap as usize)?;
        } else {
            let Some(i) = r.int(5)? else { return Ok(false) };
            let (k, v) = self.relative(self.inserted, i)?.clone();
            self.insert(k, v)?;
        }
        Ok(true)
    }

    fn required_insert_count(&self, encoded: u64) -> Result<u64> {
        if encoded == 0 {
            return Ok(0);
        }
        let max_entries = (self.max_capacity / ENTRY_OVERHEAD) as u64;
        let full = 2 * max_entries;
        if encoded > full {
            return Err(QpackError("invalid required insert count"));
        }
        let max_value = self.inserted + max_entries;
        let mut ric = max_value / full * full + encoded - 1;
        if ric > max_value {
            if ric <= full {
                return Err(QpackError("invalid required insert count"));
            }
            ric -= full;
        }
        if ric == 0 {
            return Err(QpackError("invalid required insert count"));
        }
        Ok(ric)
    }

    /// Decode a field section; `None` when it is blocked on missing table entries.
    pub fn decode(&mut self, stream: u64, block: &[u8]) -> Result<Option<Vec<Field>>> {
        const SHORT: QpackError = QpackError("truncated field section");
        let mut r = Reader { b: block, pos: 0 };
        let ric = r.int(8)?.ok_or(SHORT)?;
        let ric = self.required_insert_count(ric)?;
        if ric > self.inserted {
            return Ok(None);
        }
        let negative = block.get(r.pos).ok_or(SHORT)? & 0x80 != 0;
        let delta = r.int(7)?.ok_or(SHORT)?;
        let base = if negative { ric.checked_sub(delta + 1) } else { ric.checked_add(delta) };
        let base = base.ok_or(QpackError("invalid base"))?;

        let mut out = Vec::new();
        while r.pos < block.len() {
            let first = block[r.pos];
            let field = if first & 0x80 != 0 {
                // Indexed field line.
                let i = r.int(6)?.ok_or(SHORT)?;
                if first & 0x40 != 0 {
                    let (k, v) = static_entry(i)?;
                    (k.to_vec(), v.to_vec())
                } else {
                    self.relative(base, i)?.clone()
                }
            } else if first & 0x40 != 0 {
                // Literal with name reference.
                let i = r.int(4)?.ok_or(SHORT)?;
                let name = if first & 0x10 != 0 {
                    static_entry(i)?.0.to_vec()
                } else {
                    self.relative(base, i)?.0.clone()
                };
                (name, r.string(7)?.ok_or(SHORT)?)
            } else if first & 0x20 != 0 {
                // Literal with literal name.
                let k = r.string(3)?.ok_or(SHORT)?;
                (k, r.string(7)?.ok_or(SHORT)?)
            } else if first & 0x10 != 0 {
                // Indexed field line with post-base index.
                let i = r.int(4)?.ok_or(SHORT)?;
                self.post_base(base, i)?.clone()
            } else {
                // Literal with post-base name reference.
                let i = r.int(3)?.ok_or(SHORT)?;
                let name = self.post_base(base, i)?.0.clone();
                (name, r.string(7)?.ok_or(SHORT)?)
            };
            out.push(field);
        }
        if ric > 0 {
            encode_int(&mut self.out, 0x80, 7, stream as usize);
        }
        Ok(Some(out))
    }

    fn post_base(&self, base: u64, i: u64) -> Result<&Field> {
        self.absolute(base.checked_add(i).ok_or(QpackError("invalid post-base index"))?)
    }
}

fn static_entry(i: u64) -> Result<(&'static [u8], &'static [u8])> {
    STATIC.get(i as usize).copied().ok_or(QpackError("invalid static table index"))
}

/// RFC 9204, Appendix A.
const STATIC: [(&[u8], &[u8]); 99] = [
    (b":authority", b""),
    (b":path", b"/"),
    (b"age", b"0"),
    (b"content-disposition", b""),
    (b"content-length", b"0"),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"referer", b""),
    (b"set-cookie", b""),
    (b":method", b"CONNECT"),
    (b":method", b"DELETE"),
    (b":method", b"GET"),
    (b":method", b"HEAD"),
    (b":method", b"OPTIONS"),
    (b":method", b"POST"),
    (b":method", b"PUT"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"103"),
    (b":status", b"200"),
    (b":status", b"304"),
    (b":status", b"404"),
    (b":status", b"503"),
    (b"accept", b"*/*"),
    (b"accept", b"application/dns-message"),
    (b"accept-encoding", b"gzip, deflate, br"),
    (b"accept-ranges", b"bytes"),
    (b"access-control-allow-headers", b"cache-control"),
    (b"access-control-allow-headers", b"content-type"),
    (b"access-control-allow-origin", b"*"),
    (b"cache-control", b"max-age=0"),
    (b"cache-control", b"max-age=2592000"),
    (b"cache-control", b"max-age=604800"),
    (b"cache-control", b"no-cache"),
    (b"cache-control", b"no-store"),
    (b"cache-control", b"public, max-age=31536000"),
    (b"content-encoding", b"br"),
    (b"content-encoding", b"gzip"),
    (b"content-type", b"application/dns-message"),
    (b"content-type", b"application/javascript"),
    (b"content-type", b"application/json"),
    (b"content-type", b"application/x-www-form-urlencoded"),
    (b"content-type", b"image/gif"),
    (b"content-type", b"image/jpeg"),
    (b"content-type", b"image/png"),
    (b"content-type", b"text/css"),
    (b"content-type", b"text/html; charset=utf-8"),
    (b"content-type", b"text/plain"),
    (b"content-type", b"text/plain;charset=utf-8"),
    (b"range", b"bytes=0-"),
    (b"strict-transport-security", b"max-age=31536000"),
    (
        b"strict-transport-security",
        b"max-age=31536000; includesubdomains",
    ),
    (
        b"strict-transport-security",
        b"max-age=31536000; includesubdomains; preload",
    ),
    (b"vary", b"accept-encoding"),
    (b"vary", b"origin"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-xss-protection", b"1; mode=block"),
    (b":status", b"100"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"302"),
    (b":status", b"400"),
    (b":status", b"403"),
    (b":status", b"421"),
    (b":status", b"425"),
    (b":status", b"500"),
    (b"accept-language", b""),
    (b"access-control-allow-credentials", b"FALSE"),
    (b"access-control-allow-credentials", b"TRUE"),
    (b"access-control-allow-headers", b"*"),
    (b"access-control-allow-methods", b"get"),
    (b"access-control-allow-methods", b"get, post, options"),
    (b"access-control-allow-methods", b"options"),
    (b"access-control-expose-headers", b"content-length"),
    (b"access-control-request-headers", b"content-type"),
    (b"access-control-request-method", b"get"),
    (b"access-control-request-method", b"post"),
    (b"alt-svc", b"clear"),
    (b"authorization", b""),
    (
        b"content-security-policy",
        b"script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    (b"early-data", b"1"),
    (b"expect-ct", b""),
    (b"forwarded", b""),
    (b"if-range", b""),
    (b"origin", b""),
    (b"purpose", b"prefetch"),
    (b"server", b""),
    (b"timing-allow-origin", b"*"),
    (b"upgrade-insecure-requests", b"1"),
    (b"user-agent", b""),
    (b"x-forwarded-for", b""),
    (b"x-frame-options", b"deny"),
    (b"x-frame-options", b"sameorigin"),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn f(k: &str, v: &str) -> Field {
        (k.into(), v.into())
    }

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn round_trip_without_dynamic_table() {
        let headers = vec![
            f(":method", "GET"),
            f(":authority", "www.example.com"),
            f(":path", "/search?q=a%20b"),
            f("sec-ch-ua-mobile", "?0"),
            f("x-long", &"v".repeat(300)),
            f("cookie", ""),
        ];
        let mut d = Decoder::new(65536);
        assert_eq!(d.decode(0, &encode(&headers)).unwrap().unwrap(), headers);
        assert!(d.take_output().is_empty());
    }

    /// RFC 9204, Appendix B: B.1 to B.5 (220-byte table).
    #[test]
    fn rfc9204_examples() {
        let mut d = Decoder::new(220);
        assert_eq!(d.decode(0, &unhex("0000 510b 2f69 6e64 6578 2e68 746d 6c")).unwrap().unwrap(), vec![
            f(":path", "/index.html")
        ]);

        let section = unhex("0381 10 11");
        assert_eq!(d.decode(4, &section).unwrap(), None, "blocked until the inserts arrive");
        let inserts = unhex("3fbd01 c00f 7777 772e 6578 616d 706c 652e 636f 6d c10c 2f73 616d 706c 652f 7061 7468");
        // Split in the middle of an instruction.
        d.on_encoder_data(&inserts[..9]).unwrap();
        d.on_encoder_data(&inserts[9..]).unwrap();
        assert_eq!(d.take_output(), unhex("02"));
        assert_eq!(d.decode(4, &section).unwrap().unwrap(), vec![
            f(":authority", "www.example.com"),
            f(":path", "/sample/path")
        ]);
        assert_eq!(d.take_output(), unhex("84"));

        d.on_encoder_data(&unhex("4a63 7573 746f 6d2d 6b65 790c 6375 7374 6f6d 2d76 616c 7565")).unwrap();
        d.on_encoder_data(&unhex("02")).unwrap();
        assert_eq!(d.decode(8, &unhex("0500 80 c1 81")).unwrap().unwrap(), vec![
            f(":authority", "www.example.com"),
            f(":path", "/"),
            f("custom-key", "custom-value")
        ]);

        // B.5: insertion with eviction.
        d.on_encoder_data(&unhex("810d 6375 7374 6f6d 2d76 616c 7565 32")).unwrap();
        assert_eq!(d.inserted, 5);
        assert_eq!(d.size, 215);
        assert!(d.absolute(0).is_err());
        assert_eq!(d.absolute(4).unwrap(), &f("custom-key", "custom-value2"));
    }

    #[test]
    fn rejects_malformed_input() {
        let mut d = Decoder::new(220);
        assert!(d.decode(0, &[]).is_err());
        assert!(d.decode(0, &unhex("0000 ff ff ff ff ff ff ff ff ff ff ff")).is_err());
        assert!(d.decode(0, &unhex("0000 80")).is_err());
        assert!(d.on_encoder_data(&unhex("3fff ff")).is_ok(), "incomplete, not invalid");
        assert!(Decoder::new(220).on_encoder_data(&unhex("3fff 7f")).is_err());
    }
}
