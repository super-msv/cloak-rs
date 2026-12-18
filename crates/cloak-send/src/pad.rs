//! Padding, so the relay can't tell what was sent by its exact size: a
//! reaction from a message, a short message from a long one, how many
//! members a group has.
//!
//! - Live frames (chat lines, a shared port's small packets) under 1 KiB
//!   are padded to a multiple of 256 bytes.
//! - Mailbox and group items are padded to Padmé sizes (Nikitin et al.,
//!   "Reducing Metadata Leakage from Encrypted Files and Communication with
//!   PURBs", 2019): at most about 12% more, and few distinct sizes. At
//!   least [`ITEM_MIN`] bytes.

/// The smallest padded item content.
pub const ITEM_MIN: u64 = 512;
/// Live frames up to this size are padded.
pub const FRAME_SMALL: usize = 1024;
/// ...to a multiple of this.
pub const FRAME_STEP: usize = 256;

/// The Padmé size for `len` bytes: the mantissa keeps only as many bits as
/// the exponent's own length, so a size leaks O(log log len) bits.
pub fn padme(len: u64) -> u64 {
    if len < 2 {
        return len;
    }
    let e = 63 - len.leading_zeros() as u64; // floor(log2 len)
    let s = 64 - e.leading_zeros() as u64; // floor(log2 e) + 1
    let last = e.saturating_sub(s);
    let mask = (1u64 << last) - 1;
    (len + mask) & !mask
}

/// What an item of `len` bytes is padded to, without going past `max`.
pub fn item_size(len: u64, max: u64) -> u64 {
    padme(len.max(ITEM_MIN)).min(max).max(len)
}

/// Zeros to add to a live frame of `len` bytes (with its type byte and the
/// 2-byte padding length) so small frames share a few sizes.
pub fn frame_padding(len: usize) -> usize {
    if len >= FRAME_SMALL {
        return 0;
    }
    len.div_ceil(FRAME_STEP) * FRAME_STEP - len
}

/// A string to put in a JSON header so the whole is a multiple of 256
/// bytes: `json` is what it serializes to with `pad` empty (and left out),
/// `with` serializes it with a given pad.
pub fn header_pad(json_len: usize, with: impl Fn(&str) -> usize) -> String {
    // `,"pad":"…"` adds 9 bytes plus the pad itself.
    let target = (json_len + 10).div_ceil(FRAME_STEP) * FRAME_STEP;
    let mut pad = "0".repeat(target - json_len - 9);
    let got = with(&pad);
    if got != target {
        let n = (pad.len() + target).saturating_sub(got);
        pad = "0".repeat(n.max(1));
    }
    pad
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padme_sizes() {
        assert_eq!(padme(0), 0);
        assert_eq!(padme(512), 512);
        assert_eq!(padme(513), 544);
        assert_eq!(padme(1000), 1024);
        for len in [3u64, 100, 4097, 1_000_000, 33_554_000] {
            let p = padme(len);
            assert!(
                p >= len && (p - len) as f64 <= len as f64 * 0.12 + 1.0,
                "{len} -> {p}"
            );
        }
        // Few distinct sizes: all of 1 MB to 1.1 MB land on a handful.
        let sizes: std::collections::BTreeSet<u64> =
            (1_000_000..1_100_000).step_by(97).map(padme).collect();
        assert!(sizes.len() <= 6, "{sizes:?}");
    }

    #[test]
    fn items_and_frames() {
        assert_eq!(item_size(3, 1 << 20), 512);
        assert_eq!(item_size(900, 1000), 928);
        assert_eq!(item_size(900, 910), 910);
        assert_eq!(frame_padding(1 + 2 + 5), 248);
        assert_eq!(frame_padding(256), 0);
        assert_eq!(frame_padding(2000), 0);
    }
}
