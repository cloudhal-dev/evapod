//! A long body that is cheap to make and different at every position, so a checksum over it finds
//! lost, repeated and reordered bytes.

use std::convert::Infallible;

use bytes::{BufMut, Bytes, BytesMut};
use futures_util::{Stream, stream};
use hyper::body::Frame;
use sha2::{Digest, Sha256};

const CHUNK: u64 = 64 * 1024;

fn chunk(at: u64, len: u64) -> Bytes {
    let mut out = BytesMut::with_capacity(CHUNK as usize + 8);
    let mut word = at / 8;
    while (out.len() as u64) < len {
        out.put_u64_le(word.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        word += 1;
    }
    out.truncate(len as usize);
    out.freeze()
}

pub fn chunks(total: u64) -> impl Iterator<Item = Bytes> + Send + Sync {
    (0..total.div_ceil(CHUNK)).map(move |n| chunk(n * CHUNK, CHUNK.min(total - n * CHUNK)))
}

pub fn body(total: u64) -> impl Stream<Item = Result<Frame<Bytes>, Infallible>> + Send + Sync {
    stream::iter(chunks(total).map(|chunk| Ok(Frame::data(chunk))))
}

pub fn hex(digest: impl AsRef<[u8]>) -> String {
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn checksum(total: u64) -> String {
    let mut hash = Sha256::new();
    chunks(total).for_each(|chunk| hash.update(&chunk));
    hex(hash.finalize())
}
