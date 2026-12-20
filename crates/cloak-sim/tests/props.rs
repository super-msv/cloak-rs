//! Property tests for what's better checked over many inputs than in a
//! scenario: padding, the names derived for two contacts, and parsers fed
//! anything.

use std::collections::HashSet;

use cloak_send::contacts::Identity;
use cloak_send::pad;
use proptest::prelude::*;

proptest! {
    /// Padmé: never smaller, a fixed point, at most about 12% more, and
    /// never out of order.
    #[test]
    fn padme_sizes(len in 0u64..(1 << 40), more in 0u64..1000) {
        let p = pad::padme(len);
        prop_assert!(p >= len);
        prop_assert_eq!(pad::padme(p), p);
        if len >= 2 {
            prop_assert!((p - len) as f64 <= len as f64 * 0.12 + 1.0);
        }
        prop_assert!(pad::padme(len + more) >= p);
    }

    /// An item is padded to a Padmé size of at least 512 bytes, within its
    /// maximum (or left as it is past it).
    #[test]
    fn item_sizes(len in 0u64..(64 << 20), max in (1u64 << 20)..(64 << 20)) {
        let s = pad::item_size(len, max);
        prop_assert!(s >= len);
        if len <= max {
            prop_assert!(s <= max.max(len));
            if pad::padme(len.max(pad::ITEM_MIN)) <= max {
                prop_assert_eq!(s, pad::padme(len.max(pad::ITEM_MIN)));
            }
        }
    }

    /// Every live frame comes out as one of the wire buckets (tag
    /// included), never smaller than it was.
    #[test]
    fn frame_padding(len in 3usize..=65_519) {
        let pad = pad::frame_padding(len);
        prop_assert!(pad::is_wire_bucket(len + pad + pad::TAG));
        prop_assert_eq!(len + pad + pad::TAG, pad::wire_bucket(len + pad::TAG));
    }

    /// Parsers take anything without panicking, and what they accept is
    /// well formed.
    #[test]
    fn parsers_take_anything(text in ".{0,200}", bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        if let Some((channel, _)) = cloak_send::relay::parse_path(&text) {
            prop_assert!(channel.parse::<u32>().is_ok() || channel.len() == 64);
        }
        if let Some(id) = cloak_send::relay::parse_mailbox(&text) {
            prop_assert_eq!(id.len(), 64);
        }
        let _ = cloak_send::RelayUrl::parse(&text);
        let _ = cloak_send::Code::parse(&text);
        let _ = cloak_send::timer::Setting::parse(&bytes);
        let _ = cloak_send::timer::parse(&text);
    }

    /// A code reads back as itself.
    #[test]
    fn codes_round_trip(channel in 1u32..100_000) {
        let code = cloak_send::Code::random(channel);
        let again = cloak_send::Code::parse(&code.to_string()).unwrap();
        prop_assert_eq!(again.to_string(), code.to_string());
        prop_assert_eq!(again.channel, channel);
    }

    /// Two contacts work out the same names from either side, and the
    /// five names of a pair on a day are all different.
    #[test]
    fn pair_names_agree(a in any::<[u8; 32]>(), b in any::<[u8; 32]>(), day in 0u64..100_000) {
        let (me, them) = (Identity::from_secret(a, false), Identity::from_secret(b, false));
        prop_assume!(me.public() != them.public());
        let mine = cloak_send::sim::pair_names(&me, them.public(), day);
        let theirs = cloak_send::sim::pair_names(&them, me.public(), day);
        prop_assert_eq!(&mine[0], &theirs[1]);
        prop_assert_eq!(&mine[1], &theirs[0]);
        prop_assert_eq!(&mine[2], &theirs[3]);
        prop_assert_eq!(&mine[4], &theirs[4]);
        let set: HashSet<&String> = mine.iter().collect();
        prop_assert_eq!(set.len(), 5);
    }
}

/// Many people and days: no two names collide, across pairs, directions,
/// kinds and days (weekly prekey boxes aside, which keep their name all
/// week).
#[test]
fn derived_names_never_collide() {
    let people: Vec<Identity> = (0..24u8)
        .map(|i| Identity::from_secret([i.wrapping_mul(37).wrapping_add(1); 32], false))
        .collect();
    let mut seen: HashSet<String> = HashSet::new();
    let mut weekly: HashSet<String> = HashSet::new();
    let mut count = 0;
    for (i, a) in people.iter().enumerate() {
        for b in &people[i + 1..] {
            for day in 20_000..20_030u64 {
                let names = cloak_send::sim::pair_names(a, b.public(), day);
                for (k, n) in names.into_iter().enumerate() {
                    count += 1;
                    if k == 2 || k == 3 {
                        // Weekly: the same name on each day of a week.
                        if weekly.insert(n.clone()) {
                            assert!(seen.insert(n), "a prekey box name repeats");
                        }
                    } else {
                        assert!(seen.insert(n.clone()), "{n} repeats");
                    }
                }
            }
        }
    }
    assert!(count > 40_000);
}
