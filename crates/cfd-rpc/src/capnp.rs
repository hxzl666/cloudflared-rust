//! Minimal Cap'n Proto wire codec (unpacked, stream framing).
//!
//! Only the features needed by the tunnel RPC are implemented: structs, text,
//! data, composite lists of structs, pointer lists, capability pointers and
//! (for reading) far pointers across segments.

use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

const MAX_MESSAGE_BYTES: usize = 32 * 1024 * 1024;
const MAX_SEGMENTS: usize = 512;
const MAX_LIST_ELEMENTS: usize = 65_536;

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("capnp: {msg}"))
}

// ---------------------------------------------------------------- builder

/// Location of a struct inside a [`Builder`].
#[derive(Clone, Copy, Debug)]
pub struct StructPtr {
    data: usize,
    dw: u16,
    pw: u16,
}

/// Location of a composite list inside a [`Builder`].
#[derive(Clone, Copy, Debug)]
pub struct ListPtr {
    first: usize,
    count: u32,
    dw: u16,
    pw: u16,
}

impl ListPtr {
    pub fn len(&self) -> usize {
        self.count as usize
    }
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
    pub fn elem(&self, i: usize) -> StructPtr {
        if i >= self.len() {
            // Dummy zero-size struct: any set_* on it poisons the builder.
            return StructPtr { data: self.first, dw: 0, pw: 0 };
        }
        StructPtr {
            data: self.first + i * (self.dw as usize + self.pw as usize) * 8,
            dw: self.dw,
            pw: self.pw,
        }
    }
}

/// Single-segment message builder.
pub struct Builder {
    buf: Vec<u8>,
    failed: bool,
}

impl Default for Builder {
    fn default() -> Self {
        Self::new()
    }
}

impl Builder {
    pub fn new() -> Self {
        Builder { buf: vec![0u8; 8], failed: false }
    }

    fn alloc(&mut self, words: usize) -> usize {
        let off = self.buf.len();
        let end = words
            .checked_mul(8)
            .and_then(|b| off.checked_add(b))
            .filter(|e| *e <= MAX_MESSAGE_BYTES);
        match end {
            Some(end) => {
                self.buf.resize(end, 0);
                off
            }
            None => {
                // Poison the builder instead of panicking on oversized input;
                // into_bytes() then yields an empty (invalid) frame and
                // try_into_bytes() reports the error.
                self.failed = true;
                if self.buf.len() < 16 {
                    self.buf.resize(16, 0);
                }
                8
            }
        }
    }

    pub fn is_failed(&self) -> bool {
        self.failed
    }

    fn write_u64(&mut self, at: usize, v: u64) {
        if let Some(dst) = self.buf.get_mut(at..at + 8) {
            dst.copy_from_slice(&v.to_le_bytes());
        } else {
            self.failed = true;
        }
    }

    fn rel(&mut self, slot: usize, target: usize) -> u32 {
        // offset in words from the end of the pointer to the target
        if slot % 8 != 0 || target % 8 != 0 {
            self.failed = true;
            return 0;
        }
        let off = (target as i64 - (slot as i64 + 8)) / 8;
        if !(-(1 << 29)..(1 << 29)).contains(&off) {
            self.failed = true;
            return 0;
        }
        (off as i32 as u32) & 0x3fff_ffff
    }

    fn write_struct_ptr(&mut self, slot: usize, target: usize, dw: u16, pw: u16) {
        let v = ((self.rel(slot, target) as u64) << 2)
            | ((dw as u64) << 32)
            | ((pw as u64) << 48);
        self.write_u64(slot, v);
    }

    /// Initialise the root struct of the message.
    pub fn init_root(&mut self, dw: u16, pw: u16) -> StructPtr {
        self.init_struct_at(0, dw, pw)
    }

    fn init_struct_at(&mut self, slot: usize, dw: u16, pw: u16) -> StructPtr {
        let data = self.alloc(dw as usize + pw as usize);
        self.write_struct_ptr(slot, data, dw, pw);
        StructPtr { data, dw, pw }
    }

    fn slot(&mut self, s: StructPtr, idx: usize) -> usize {
        if idx >= s.pw as usize {
            self.failed = true;
            return 0;
        }
        s.data + s.dw as usize * 8 + idx * 8
    }

    pub fn init_struct(&mut self, s: StructPtr, idx: usize, dw: u16, pw: u16) -> StructPtr {
        let slot = self.slot(s, idx);
        self.init_struct_at(slot, dw, pw)
    }

    pub fn set_u8(&mut self, s: StructPtr, byte: usize, v: u8) {
        if byte >= s.dw as usize * 8 { self.failed = true; return; }
        match self.buf.get_mut(s.data + byte) { Some(d) => *d = v, None => self.failed = true }
    }
    pub fn set_u16(&mut self, s: StructPtr, byte: usize, v: u16) {
        if byte.checked_add(2).is_none_or(|e| e > s.dw as usize * 8) { self.failed = true; return; }
        match s.data.checked_add(byte).and_then(|a| a.checked_add(2).map(|e| (a, e))).and_then(|(a, e)| self.buf.get_mut(a..e)) { Some(d) => d.copy_from_slice(&v.to_le_bytes()), None => self.failed = true }
    }
    pub fn set_u32(&mut self, s: StructPtr, byte: usize, v: u32) {
        if byte.checked_add(4).is_none_or(|e| e > s.dw as usize * 8) { self.failed = true; return; }
        match s.data.checked_add(byte).and_then(|a| a.checked_add(4).map(|e| (a, e))).and_then(|(a, e)| self.buf.get_mut(a..e)) { Some(d) => d.copy_from_slice(&v.to_le_bytes()), None => self.failed = true }
    }
    pub fn set_u64(&mut self, s: StructPtr, byte: usize, v: u64) {
        if byte.checked_add(8).is_none_or(|e| e > s.dw as usize * 8) { self.failed = true; return; }
        match s.data.checked_add(byte).and_then(|a| a.checked_add(8).map(|e| (a, e))).and_then(|(a, e)| self.buf.get_mut(a..e)) { Some(d) => d.copy_from_slice(&v.to_le_bytes()), None => self.failed = true }
    }
    pub fn set_bit(&mut self, s: StructPtr, bit: usize, v: bool) {
        let byte = bit / 8;
        if byte >= s.dw as usize * 8 { self.failed = true; return; }
        let mask = 1u8 << (bit % 8);
        match self.buf.get_mut(s.data + byte) {
            Some(d) => { if v { *d |= mask; } else { *d &= !mask; } }
            None => self.failed = true,
        }
    }

    fn write_byte_list_ptr(&mut self, slot: usize, target: usize, count: usize) {
        let v = ((self.rel(slot, target) as u64) << 2) | 1 | (2u64 << 32) | ((count as u64) << 35);
        self.write_u64(slot, v);
    }

    /// Text: NUL-terminated byte list.
    pub fn set_text(&mut self, s: StructPtr, idx: usize, text: &str) {
        let slot = self.slot(s, idx);
        self.set_text_at(slot, text);
    }

    fn set_text_at(&mut self, slot: usize, text: &str) {
        let n = text.len() + 1;
        let words = n.div_ceil(8);
        let off = self.alloc(words);
        if !self.failed { self.buf[off..off + text.len()].copy_from_slice(text.as_bytes()); }
        self.write_byte_list_ptr(slot, off, n);
    }

    pub fn set_data(&mut self, s: StructPtr, idx: usize, data: &[u8]) {
        let slot = self.slot(s, idx);
        let words = data.len().div_ceil(8);
        let off = self.alloc(words.max(0));
        if !self.failed { self.buf[off..off + data.len()].copy_from_slice(data); }
        self.write_byte_list_ptr(slot, off, data.len());
    }

    /// List(Text)
    pub fn set_text_list<S: AsRef<str>>(&mut self, s: StructPtr, idx: usize, items: &[S]) {
        if items.len() >= (1 << 29) {
            self.failed = true;
        }
        let slot = self.slot(s, idx);
        if self.failed {
            return;
        }
        let off = self.alloc(items.len());
        let v = ((self.rel(slot, off) as u64) << 2) | 1 | (6u64 << 32) | ((items.len() as u64) << 35);
        self.write_u64(slot, v);
        for (i, t) in items.iter().enumerate() {
            self.set_text_at(off + i * 8, t.as_ref());
        }
    }

    /// Composite list of structs.
    pub fn init_struct_list(&mut self, s: StructPtr, idx: usize, count: usize, dw: u16, pw: u16) -> ListPtr {
        let slot = self.slot(s, idx);
        if count >= (1 << 29) {
            self.failed = true;
        }
        let words = match count.checked_mul(dw as usize + pw as usize) {
            Some(w) => w,
            None => { self.failed = true; 0 }
        };
        if self.failed {
            return ListPtr { first: 8, count: 0, dw, pw };
        }
        let tag = self.alloc(1 + words);
        let v = ((self.rel(slot, tag) as u64) << 2) | 1 | (7u64 << 32) | ((words as u64) << 35);
        self.write_u64(slot, v);
        let tagv = ((count as u64) << 2) | ((dw as u64) << 32) | ((pw as u64) << 48);
        self.write_u64(tag, tagv);
        ListPtr { first: tag + 8, count: count as u32, dw, pw }
    }

    /// "Other" pointer of capability kind (index into the cap table).
    pub fn set_cap(&mut self, s: StructPtr, idx: usize, cap_index: u32) {
        let slot = self.slot(s, idx);
        self.write_u64(slot, 3 | ((cap_index as u64) << 32));
    }

    /// Finish and return the stream-framed bytes (one segment).
    pub fn try_into_bytes(mut self) -> io::Result<Vec<u8>> {
        if self.failed {
            return Err(bad("builder message too large"));
        }
        let words = (self.buf.len() / 8 - 0) as u32;
        // segment 0 includes the root pointer word that we reserved.
        let mut out = Vec::with_capacity(8 + self.buf.len());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&words.to_le_bytes());
        out.append(&mut self.buf);
        Ok(out)
    }
}

// ----------------------------------------------------------------- reader

/// A fully received message (all segments).
#[derive(Debug, Clone)]
pub struct Message {
    segs: Vec<Vec<u8>>,
}

/// Read one stream-framed message. Returns `Ok(None)` on clean EOF.
pub async fn read_message<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<Message>> {
    let mut b = [0u8; 1];
    if r.read(&mut b).await? == 0 {
        return Ok(None);
    }
    read_message_after(r, b[0]).await.map(Some)
}

/// Finish reading a message whose first byte has already been consumed.
/// (Lets callers `select!` on the cancel-safe first-byte read.)
pub async fn read_message_after<R: AsyncRead + Unpin>(r: &mut R, first_byte: u8) -> io::Result<Message> {
    let mut first = [first_byte, 0, 0, 0];
    r.read_exact(&mut first[1..]).await?;
    let nseg = u32::from_le_bytes(first) as usize + 1;
    if nseg > MAX_SEGMENTS {
        return Err(bad("too many segments"));
    }
    let mut sizes = Vec::with_capacity(nseg);
    let mut b4 = [0u8; 4];
    let mut total = 0usize;
    for _ in 0..nseg {
        r.read_exact(&mut b4).await?;
        let w = u32::from_le_bytes(b4) as usize;
        let bytes = w.checked_mul(8).ok_or_else(|| bad("size overflow"))?;
        total = total.checked_add(bytes).ok_or_else(|| bad("size overflow"))?;
        if total > MAX_MESSAGE_BYTES {
            return Err(bad("message too large"));
        }
        sizes.push(bytes);
    }
    if nseg % 2 == 0 {
        r.read_exact(&mut b4).await?; // padding to 8 bytes
    }
    let mut segs = Vec::with_capacity(nseg);
    for sz in sizes {
        let mut v = vec![0u8; sz];
        r.read_exact(&mut v).await?;
        segs.push(v);
    }
    Ok(Message { segs })
}

impl Message {
    /// Parse a message from an in-memory buffer (stream framing).
    pub fn from_bytes(buf: &[u8]) -> io::Result<Message> {
        let rd = |o: usize| -> io::Result<u32> {
            buf.get(o..o + 4)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
                .ok_or_else(|| bad("truncated"))
        };
        let nseg = rd(0)? as usize + 1;
        if nseg > MAX_SEGMENTS {
            return Err(bad("too many segments"));
        }
        let mut pos = 4 + nseg * 4;
        if nseg % 2 == 0 {
            pos += 4;
        }
        let mut segs = Vec::with_capacity(nseg);
        let mut total = 0usize;
        for i in 0..nseg {
            let sz = (rd(4 + i * 4)? as usize).checked_mul(8).ok_or_else(|| bad("size overflow"))?;
            total = total.checked_add(sz).ok_or_else(|| bad("size overflow"))?;
            if total > MAX_MESSAGE_BYTES {
                return Err(bad("message too large"));
            }
            let end = pos.checked_add(sz).ok_or_else(|| bad("size overflow"))?;
            let s = buf.get(pos..end).ok_or_else(|| bad("truncated segment"))?;
            segs.push(s.to_vec());
            pos = end;
        }
        Ok(Message { segs })
    }

    pub fn root(&self) -> io::Result<Option<StructR<'_>>> {
        self.resolve_struct(0, 0)
    }

    fn word(&self, seg: usize, off: usize) -> io::Result<u64> {
        let s = self.segs.get(seg).ok_or_else(|| bad("bad segment id"))?;
        let end = off.checked_add(8).ok_or_else(|| bad("pointer out of bounds"))?;
        s.get(off..end)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
            .ok_or_else(|| bad("pointer out of bounds"))
    }

    /// Follow far pointers; returns (segment, content byte offset, pointer-word) where the
    /// pointer word has its offset field relative to the returned content location resolved.
    fn follow(&self, seg: usize, slot: usize) -> io::Result<Option<(usize, usize, u64)>> {
        let p = self.word(seg, slot)?;
        if p == 0 {
            return Ok(None);
        }
        match p & 3 {
            2 => {
                let double = p & 4 != 0;
                let pad_off = ((p >> 3) & 0x1fff_ffff) as usize * 8;
                let pad_seg = (p >> 32) as usize;
                if !double {
                    let land = self.word(pad_seg, pad_off)?;
                    // landing pad holds an ordinary pointer
                    let (kind, off) = (land & 3, ((land as u32 as i32) >> 2) as i64);
                    if kind == 2 || kind == 3 {
                        return Err(bad("unexpected pointer in landing pad"));
                    }
                    let target = pad_off as i64 + 8 + off * 8;
                    if target < 0 {
                        return Err(bad("negative offset"));
                    }
                    Ok(Some((pad_seg, target as usize, land)))
                } else {
                    let far = self.word(pad_seg, pad_off)?;
                    let tag_off = pad_off.checked_add(8).ok_or_else(|| bad("pointer out of bounds"))?;
                    let tag = self.word(pad_seg, tag_off)?;
                    if far & 3 != 2 || far & 4 != 0 {
                        return Err(bad("bad double far"));
                    }
                    let c_seg = (far >> 32) as usize;
                    if c_seg >= self.segs.len() {
                        return Err(bad("bad segment id"));
                    }
                    let c_off = (((far >> 3) & 0x1fff_ffff) as usize)
                        .checked_mul(8)
                        .ok_or_else(|| bad("pointer out of bounds"))?;
                    Ok(Some((c_seg, c_off, tag)))
                }
            }
            _ => {
                let off = ((p as u32 as i32) >> 2) as i64;
                let target = slot as i64 + 8 + off * 8;
                if target < 0 {
                    return Err(bad("negative offset"));
                }
                Ok(Some((seg, target as usize, p)))
            }
        }
    }

    fn resolve_struct(&self, seg: usize, slot: usize) -> io::Result<Option<StructR<'_>>> {
        let Some((s, off, p)) = self.follow(seg, slot)? else { return Ok(None) };
        if p & 3 != 0 {
            return Err(bad("expected struct pointer"));
        }
        let dw = ((p >> 32) & 0xffff) as u16;
        let pw = ((p >> 48) & 0xffff) as u16;
        let size = (dw as usize + pw as usize) * 8;
        let end = off.checked_add(size).ok_or_else(|| bad("struct out of bounds"))?;
        let seg_len = self.segs.get(s).ok_or_else(|| bad("bad segment id"))?.len();
        if end > seg_len {
            return Err(bad("struct out of bounds"));
        }
        Ok(Some(StructR { m: self, seg: s, off, dw, pw }))
    }
}

/// Struct reader.
#[derive(Clone, Copy)]
pub struct StructR<'a> {
    m: &'a Message,
    seg: usize,
    off: usize,
    dw: u16,
    pw: u16,
}

impl<'a> StructR<'a> {
    fn data_bytes<const N: usize>(&self, byte: usize) -> [u8; N] {
        let mut out = [0u8; N];
        if let Some(end_rel) = byte.checked_add(N) {
            if end_rel <= self.dw as usize * 8 {
                if let (Some(start), Some(end)) = (self.off.checked_add(byte), self.off.checked_add(end_rel)) {
                    if let Some(slice) = self.m.segs.get(self.seg).and_then(|s| s.get(start..end)) {
                        out.copy_from_slice(slice);
                    }
                }
            }
        }
        out
    }
    pub fn u8(&self, byte: usize) -> u8 {
        self.data_bytes::<1>(byte)[0]
    }
    pub fn u16(&self, byte: usize) -> u16 {
        u16::from_le_bytes(self.data_bytes(byte))
    }
    pub fn u32(&self, byte: usize) -> u32 {
        u32::from_le_bytes(self.data_bytes(byte))
    }
    pub fn u64(&self, byte: usize) -> u64 {
        u64::from_le_bytes(self.data_bytes(byte))
    }
    pub fn i64(&self, byte: usize) -> i64 {
        self.u64(byte) as i64
    }
    pub fn bit(&self, bit: usize) -> bool {
        self.u8(bit / 8) & (1 << (bit % 8)) != 0
    }

    fn slot(&self, idx: usize) -> Option<usize> {
        (idx < self.pw as usize).then(|| self.off + self.dw as usize * 8 + idx * 8)
    }

    pub fn is_null(&self, idx: usize) -> bool {
        match self.slot(idx) {
            None => true,
            Some(s) => self.m.word(self.seg, s).map(|w| w == 0).unwrap_or(true),
        }
    }

    pub fn struct_ptr(&self, idx: usize) -> io::Result<Option<StructR<'a>>> {
        match self.slot(idx) {
            None => Ok(None),
            Some(s) => self.m.resolve_struct(self.seg, s),
        }
    }

    /// Raw capability index if the pointer is a capability pointer.
    pub fn cap_index(&self, idx: usize) -> Option<u32> {
        let s = self.slot(idx)?;
        let w = self.m.word(self.seg, s).ok()?;
        (w & 3 == 3).then_some((w >> 32) as u32)
    }

    fn byte_list(&self, idx: usize) -> io::Result<Option<(&'a [u8], usize)>> {
        let Some(slot) = self.slot(idx) else { return Ok(None) };
        let Some((seg, off, p)) = self.m.follow(self.seg, slot)? else { return Ok(None) };
        if p & 3 != 1 || (p >> 32) & 7 != 2 {
            return Err(bad("expected byte list"));
        }
        let n = (p >> 35) as usize;
        let s = self.m.segs.get(seg).ok_or_else(|| bad("bad segment id"))?;
        let end = off.checked_add(n).ok_or_else(|| bad("list out of bounds"))?;
        let b = s.get(off..end).ok_or_else(|| bad("list out of bounds"))?;
        Ok(Some((b, n)))
    }

    pub fn text(&self, idx: usize) -> io::Result<String> {
        match self.byte_list(idx)? {
            None => Ok(String::new()),
            Some((b, _)) => {
                let b = b.strip_suffix(&[0]).ok_or_else(|| bad("text missing NUL terminator"))?;
                String::from_utf8(b.to_vec()).map_err(|_| bad("text is not valid UTF-8"))
            }
        }
    }

    pub fn data(&self, idx: usize) -> io::Result<&'a [u8]> {
        Ok(self.byte_list(idx)?.map(|x| x.0).unwrap_or(&[]))
    }

    /// Composite (or pointer-sized) list of structs.
    pub fn struct_list(&self, idx: usize) -> io::Result<Vec<StructR<'a>>> {
        let Some(slot) = self.slot(idx) else { return Ok(vec![]) };
        let Some((seg, off, p)) = self.m.follow(self.seg, slot)? else { return Ok(vec![]) };
        if p & 3 != 1 || (p >> 32) & 7 != 7 {
            return Err(bad("expected composite list"));
        }
        let words = (p >> 35) as usize;
        let tag = self.m.word(seg, off)?;
        if tag & 3 != 0 {
            return Err(bad("expected struct tag"));
        }
        let raw_count = (tag as u32 as i32) >> 2;
        if raw_count < 0 {
            return Err(bad("negative list count"));
        }
        let count = raw_count as usize;
        if count > MAX_LIST_ELEMENTS {
            return Err(bad("list too large"));
        }
        let dw = ((tag >> 32) & 0xffff) as u16;
        let pw = ((tag >> 48) & 0xffff) as u16;
        let stride = (dw as usize + pw as usize) * 8;
        let total_bytes = count.checked_mul(stride).ok_or_else(|| bad("list size overflow"))?;
        let word_bytes = words.checked_mul(8).ok_or_else(|| bad("list size overflow"))?;
        let seg_len = self.m.segs.get(seg).ok_or_else(|| bad("bad segment id"))?.len();
        let data_start = off.checked_add(8).ok_or_else(|| bad("list out of bounds"))?;
        let data_end = data_start.checked_add(total_bytes).ok_or_else(|| bad("list out of bounds"))?;
        if total_bytes > word_bytes || data_end > seg_len {
            return Err(bad("list out of bounds"));
        }
        Ok((0..count)
            .map(|i| StructR { m: self.m, seg, off: data_start + i * stride, dw, pw })
            .collect())
    }

    /// List(Text)
    pub fn text_list(&self, idx: usize) -> io::Result<Vec<String>> {
        let Some(slot) = self.slot(idx) else { return Ok(vec![]) };
        let Some((seg, off, p)) = self.m.follow(self.seg, slot)? else { return Ok(vec![]) };
        if p & 3 != 1 || (p >> 32) & 7 != 6 {
            return Err(bad("expected pointer list"));
        }
        let count = (p >> 35) as usize;
        if count > MAX_LIST_ELEMENTS {
            return Err(bad("list too large"));
        }
        let seg_len = self.m.segs.get(seg).ok_or_else(|| bad("bad segment id"))?.len();
        let list_bytes = count.checked_mul(8).ok_or_else(|| bad("list size overflow"))?;
        let list_end = off.checked_add(list_bytes).ok_or_else(|| bad("list out of bounds"))?;
        if list_end > seg_len {
            return Err(bad("list out of bounds"));
        }
        let mut out = Vec::with_capacity(count.min(1024));
        for i in 0..count {
            let eslot = off + i * 8;
            let Some((s2, o2, p2)) = self.m.follow(seg, eslot)? else {
                out.push(String::new());
                continue;
            };
            if p2 & 3 != 1 || (p2 >> 32) & 7 != 2 {
                return Err(bad("expected text"));
            }
            let n = (p2 >> 35) as usize;
            let s2_bytes = self.m.segs.get(s2).ok_or_else(|| bad("bad segment id"))?;
            let end = o2.checked_add(n).ok_or_else(|| bad("text out of bounds"))?;
            let b = s2_bytes.get(o2..end).ok_or_else(|| bad("text out of bounds"))?;
            let b = b.strip_suffix(&[0]).ok_or_else(|| bad("text missing NUL terminator"))?;
            out.push(String::from_utf8(b.to_vec()).map_err(|_| bad("text is not valid UTF-8"))?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_struct_text_data_list() {
        let mut b = Builder::new();
        let root = b.init_root(2, 4);
        b.set_u32(root, 0, 0xdead_beef);
        b.set_u16(root, 4, 7);
        b.set_u64(root, 8, 1 << 40);
        b.set_bit(root, 6 * 8, true);
        b.set_text(root, 0, "hello");
        b.set_data(root, 1, &[1, 2, 3, 4, 5, 6, 7, 8, 9]);
        b.set_text_list(root, 2, &["a", "bcd"]);
        let l = b.init_struct_list(root, 3, 2, 0, 2);
        b.set_text(l.elem(0), 0, "k0");
        b.set_text(l.elem(0), 1, "v0");
        b.set_text(l.elem(1), 0, "k1");
        let bytes = b.try_into_bytes().unwrap_or_default();
        let m = Message::from_bytes(&bytes).unwrap();
        let r = m.root().unwrap().unwrap();
        assert_eq!(r.u32(0), 0xdead_beef);
        assert_eq!(r.u16(4), 7);
        assert_eq!(r.u64(8), 1 << 40);
        assert!(r.bit(48));
        assert_eq!(r.text(0).unwrap(), "hello");
        assert_eq!(r.data(1).unwrap(), &[1, 2, 3, 4, 5, 6, 7, 8, 9]);
        assert_eq!(r.text_list(2).unwrap(), vec!["a", "bcd"]);
        let l = r.struct_list(3).unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].text(1).unwrap(), "v0");
        assert_eq!(l[1].text(0).unwrap(), "k1");
        assert_eq!(l[1].text(1).unwrap(), "");
    }

    #[test]
    fn oversize_builder_poisons_not_panics() {
        let mut b = Builder::new();
        let root = b.init_root(0, 1);
        let huge = "x".repeat(MAX_MESSAGE_BYTES + 8);
        b.set_text(root, 0, &huge);
        assert!(b.is_failed());
        assert!(b.try_into_bytes().is_err());
        // Out-of-range schema offsets poison instead of panicking.
        let mut b = Builder::new();
        let root = b.init_root(1, 1);
        b.set_u64(root, 8, 1);
        b.set_text(root, 5, "nope");
        assert!(b.is_failed());
        assert!(b.try_into_bytes().is_err());
    }

    #[test]
    fn golden_simple_struct_bytes() {
        // struct { u32 @0 = 5 } with 1 data word, 0 pointers.
        let mut b = Builder::new();
        let r = b.init_root(1, 0);
        b.set_u32(r, 0, 5);
        let bytes = b.try_into_bytes().unwrap_or_default();
        assert_eq!(
            bytes,
            [
                0, 0, 0, 0, 2, 0, 0, 0, // framing: 1 segment, 2 words
                0, 0, 0, 0, 1, 0, 0, 0, // root struct ptr: offset 0, 1 data word, 0 ptrs
                5, 0, 0, 0, 0, 0, 0, 0 // data
            ]
        );
    }

    #[test]
    fn far_pointer_read() {
        // Two segments: seg0 = [far ptr -> seg1 pad]; seg1 = [pad struct ptr, struct data].
        let mut seg0 = vec![0u8; 8];
        // far pointer, single, landing pad at word 0 of segment 1
        let far: u64 = 2 | (0 << 3) | (1u64 << 32);
        seg0.copy_from_slice(&far.to_le_bytes());
        let mut seg1 = vec![0u8; 16];
        let pad: u64 = (1u64 << 32) | 0; // offset 0 -> struct immediately after pad, 1 data word
        seg1[0..8].copy_from_slice(&pad.to_le_bytes());
        seg1[8..16].copy_from_slice(&42u64.to_le_bytes());
        let mut buf = vec![];
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&2u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend(seg0);
        buf.extend(seg1);
        let m = Message::from_bytes(&buf).unwrap();
        let r = m.root().unwrap().unwrap();
        assert_eq!(r.u64(0), 42);
    }

    fn single_seg_msg(words: &[u64]) -> Message {
        let mut buf = Vec::with_capacity(8 + words.len() * 8);
        buf.extend_from_slice(&0u32.to_le_bytes()); // 1 segment
        buf.extend_from_slice(&(words.len() as u32).to_le_bytes());
        for w in words {
            buf.extend_from_slice(&w.to_le_bytes());
        }
        Message::from_bytes(&buf).unwrap()
    }

    #[test]
    fn malformed_double_far_bad_segment_returns_err() {
        // Root struct: 0 data words, 1 pointer word at word 1.
        // Pointer 0 (word 1): double-far pointer (kind=2, double=1 -> 6) to landing pad at word 2 of seg 0.
        // Landing pad (word 2): single-far pointer to segment 7 (out of bounds), offset 0.
        // Tag (word 3): byte list pointer (kind=1, elem_size=2, count=4).
        let root_ptr: u64 = (0u64 << 2) | (0u64 << 32) | (1u64 << 48);
        let double_far: u64 = 2 | 4 | (2u64 << 3) | (0u64 << 32);
        let far_bad_seg: u64 = 2 | (0u64 << 3) | (7u64 << 32);
        let byte_list_tag: u64 = 1 | (2u64 << 32) | (4u64 << 35);
        let m = single_seg_msg(&[root_ptr, double_far, far_bad_seg, byte_list_tag]);
        let r = m.root().unwrap().unwrap();
        assert!(r.text(0).is_err());
        assert!(r.data(0).is_err());

        // Same with composite struct list tag and pointer list tag
        let comp_list_tag: u64 = 1 | (7u64 << 32) | (1u64 << 35);
        let m2 = single_seg_msg(&[root_ptr, double_far, far_bad_seg, comp_list_tag]);
        assert!(m2.root().unwrap().unwrap().struct_list(0).is_err());

        let ptr_list_tag: u64 = 1 | (6u64 << 32) | (1u64 << 35);
        let m3 = single_seg_msg(&[root_ptr, double_far, far_bad_seg, ptr_list_tag]);
        assert!(m3.root().unwrap().unwrap().text_list(0).is_err());
    }

    #[test]
    fn malformed_struct_list_negative_and_huge_counts_return_err() {
        // Root struct: 0 data words, 1 pointer word (word 1).
        // Pointer 0 (word 1): composite list at offset 0 (word 2), words = 0.
        let root_ptr: u64 = (0u64 << 2) | (0u64 << 32) | (1u64 << 48);
        let list_ptr: u64 = 1 | (0u64 << 2) | (7u64 << 32) | (0u64 << 35);

        // Negative count (-1 encoded in signed 30-bit offset field) with stride 0 (dw=0, pw=0).
        let neg_tag: u64 = ((-1i32 as u32) << 2) as u64;
        let m_neg = single_seg_msg(&[root_ptr, list_ptr, neg_tag]);
        assert!(m_neg.root().unwrap().unwrap().struct_list(0).is_err());

        // Huge positive count (0x1fff_ffff) with stride 0 (dw=0, pw=0) -> previously OOM/capacity overflow.
        let huge_tag: u64 = (0x1fff_ffffu64) << 2;
        let m_huge = single_seg_msg(&[root_ptr, list_ptr, huge_tag]);
        assert!(m_huge.root().unwrap().unwrap().struct_list(0).is_err());

        // Overflow / out-of-bounds count * stride.
        let oob_tag: u64 = (1000u64 << 2) | (0xffffu64 << 32) | (0xffffu64 << 48);
        let m_oob = single_seg_msg(&[root_ptr, list_ptr, oob_tag]);
        assert!(m_oob.root().unwrap().unwrap().struct_list(0).is_err());
    }

    #[test]
    fn malformed_text_list_huge_count_returns_err() {
        let root_ptr: u64 = (0u64 << 2) | (0u64 << 32) | (1u64 << 48);
        let huge_ptr_list: u64 = 1 | (0u64 << 2) | (6u64 << 32) | (0x0fff_ffffu64 << 35);
        let m = single_seg_msg(&[root_ptr, huge_ptr_list]);
        assert!(m.root().unwrap().unwrap().text_list(0).is_err());
    }
}
