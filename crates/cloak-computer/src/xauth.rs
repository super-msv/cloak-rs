//! X11 cookies: a random MIT-MAGIC-COOKIE-1 for a virtual display, and
//! the Xauthority file the server and its apps read it from.
//!
//! The file holds one entry for any host and any display number, so it
//! works for a display whose number is picked when the server starts.
//!
//! ```
//! use cloak_computer::xauth::Cookie;
//!
//! let c = Cookie::random();
//! let file = c.xauthority();
//! assert_eq!(&file[..2], &[0xff, 0xff]); // any host
//! assert!(file.ends_with(c.bytes()));
//! ```

/// The protocol's name.
pub const MIT: &str = "MIT-MAGIC-COOKIE-1";

/// A cookie.
#[derive(Clone, PartialEq, Eq)]
pub struct Cookie([u8; 16]);

impl std::fmt::Debug for Cookie {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Cookie(…)")
    }
}

impl Cookie {
    /// A new random one.
    pub fn random() -> Cookie {
        Cookie(rand::random())
    }

    /// From its bytes.
    pub fn from_bytes(b: [u8; 16]) -> Cookie {
        Cookie(b)
    }

    /// Its bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// An Xauthority file with it, for any host and display.
    pub fn xauthority(&self) -> Vec<u8> {
        let mut out = Vec::new();
        // FamilyWild, an empty address and an empty display number match
        // any.
        out.extend_from_slice(&0xffffu16.to_be_bytes());
        for field in [&b""[..], &b""[..], MIT.as_bytes(), &self.0[..]] {
            out.extend_from_slice(&(field.len() as u16).to_be_bytes());
            out.extend_from_slice(field);
        }
        out
    }
}

/// The MIT cookie for display `number` in an Xauthority file's bytes, if
/// there's one (an entry for this machine's name, a local or any host).
pub fn find(file: &[u8], number: u32, hostname: &str) -> Option<Cookie> {
    let mut i = 0;
    let field = |i: &mut usize| -> Option<Vec<u8>> {
        let len = u16::from_be_bytes([*file.get(*i)?, *file.get(*i + 1)?]) as usize;
        let v = file.get(*i + 2..*i + 2 + len)?.to_vec();
        *i += 2 + len;
        Some(v)
    };
    let want = number.to_string();
    while i + 2 <= file.len() {
        let family = u16::from_be_bytes([file[i], file[i + 1]]);
        i += 2;
        let address = field(&mut i)?;
        let num = field(&mut i)?;
        let name = field(&mut i)?;
        let data = field(&mut i)?;
        let host_ok = family == 0xffff
            || (family == 256 && (address.is_empty() || address == hostname.as_bytes()));
        let num_ok = num.is_empty() || num == want.as_bytes();
        if host_ok && num_ok && name == MIT.as_bytes() && data.len() == 16 {
            let mut b = [0u8; 16];
            b.copy_from_slice(&data);
            return Some(Cookie(b));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_its_own_entry() {
        let c = Cookie::random();
        assert_eq!(find(&c.xauthority(), 7, "box"), Some(c.clone()));
        // A local entry for another display isn't it.
        let mut other = Vec::new();
        other.extend_from_slice(&256u16.to_be_bytes());
        for f in [&b"box"[..], &b"3"[..], MIT.as_bytes(), &[1u8; 16][..]] {
            other.extend_from_slice(&(f.len() as u16).to_be_bytes());
            other.extend_from_slice(f);
        }
        assert_eq!(find(&other, 7, "box"), None);
        assert_eq!(find(&other, 3, "box"), Some(Cookie([1; 16])));
        assert_eq!(find(&other, 3, "elsewhere"), None);
        assert_eq!(find(&[0, 1, 2], 0, "x"), None);
        assert_eq!(format!("{c:?}"), "Cookie(…)");
    }
}
