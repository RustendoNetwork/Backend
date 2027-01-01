//! Keeps personal data out of the logs: every line the services log goes through [`mask`], so a new log
//! line cannot print an email address or a player's IP address by mistake.

use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Cuts the name off email addresses (`@example.org`) and the second half off public IP addresses
/// (`81.2.x.x`, `2001:db8::x`). Loopback and private addresses are this network's own, and stay.
pub fn mask(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    // Colour codes are kept as they are; the text between them is masked piece by piece.
    while let Some((start, end)) = colour_code(rest) {
        out += &mask_text(&rest[..start]);
        out += &rest[start..end];
        rest = &rest[end..];
    }
    out + &mask_text(rest)
}

/// Where the first `ESC [ digits and ; m` is. Any other ESC is text like the rest, or it would hide what follows it.
fn colour_code(s: &str) -> Option<(usize, usize)> {
    s.match_indices("\x1b[").find_map(|(start, esc)| {
        let args = &s[start + esc.len()..];
        let len = args.find(|c: char| !c.is_ascii_digit() && c != ';')?;
        args[len..].starts_with('m').then_some((start, start + esc.len() + len + 1))
    })
}

/// [`mask`] for binary data that holds text, such as station URLs, before it is logged as hex. Every byte counts as
/// one character, and none as a colour code.
pub fn mask_bytes(data: &[u8]) -> Vec<u8> {
    let text: String = data.iter().map(|&b| char::from(b)).collect();
    mask_text(&text).chars().map(|c| c as u8).collect() // all below 256: from `data`, or ASCII put in by the mask
}

fn mask_text(s: &str) -> String {
    let s = runs(s, |c| c.is_ascii_digit() || c == '.', false, mask_v4);
    let s = runs(&s, |c| c.is_ascii_hexdigit() || c == ':', true, mask_v6);
    mask_emails(&s)
}

/// Replaces each longest run of `part` characters. `whole_word`: not one that is a piece of a longer word, as
/// hex digits often are.
fn runs(s: &str, part: impl Fn(char) -> bool, whole_word: bool, replace: impl Fn(&str) -> Option<String>) -> String {
    // ASCII only: in binary data the byte next to an address can be any letter above it.
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find(&part) {
        let end = rest[start..].find(|c| !part(c)).map_or(rest.len(), |n| start + n);
        out += &rest[..start];
        let run = &rest[start..end];
        // "peer:2001:db8::1" and "from 1.2.3.4." : the punctuation around an address is not part of it.
        let lead = usize::from(run.starts_with(':') && !run.starts_with("::"));
        // The dot: "::ffff:81" in front of ".2.x.x" is the start of an address masked already.
        let after = rest[end..].strip_prefix('.').unwrap_or(&rest[end..]);
        // An escaped line break in a quoted value (`\n81.2..`) ends in a letter, but is not a word.
        let escaped = ["\\n", "\\r", "\\t"].iter().any(|e| out.ends_with(e));
        let glued = whole_word && (lead == 0 && !escaped && out.ends_with(word) || after.starts_with(word));
        let core = &run[lead..];
        let trimmed = core.trim_end_matches(['.', ':']);
        match (!glued).then(|| replace(core).map(|m| (m, "")).or_else(|| Some((replace(trimmed)?, &core[trimmed.len()..])))).flatten() {
            Some((masked, tail)) => out.extend([&run[..lead], &masked, tail]),
            None => out += run,
        }
        rest = &rest[end..];
    }
    out + rest
}

fn mask_v4(s: &str) -> Option<String> {
    let ip: Ipv4Addr = s.parse().ok()?;
    let [a, b, ..] = ip.octets();
    (!ip.is_private() && !ip.is_loopback() && !ip.is_unspecified()).then(|| format!("{a}.{b}.x.x"))
}

/// 2000::/3 holds every public address; a stray `a::b` is not one.
fn mask_v6(s: &str) -> Option<String> {
    let ip: Ipv6Addr = s.parse().ok()?;
    let [a, b, ..] = ip.segments();
    (0x2000..0x4000).contains(&a).then(|| format!("{a:x}:{b:x}::x"))
}

fn mask_emails(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.find('@') {
        let name = &rest[..at];
        let domain = rest[at + 1..].starts_with(char::is_alphanumeric);
        let keep = name.rfind(|c: char| c.is_whitespace() || "<>()[]\",:;=\\".contains(c)).map_or(0, |i| i + name[i..].chars().next().map_or(1, char::len_utf8));
        out += if domain { &name[..keep] } else { name };
        out.push('@');
        rest = &rest[at + 1..];
    }
    out + rest
}

/// Standard output for the logger, with every line masked. The logger writes one whole line at a time.
pub struct MaskedStdout;

impl Write for MaskedStdout {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        io::stdout().write_all(mask(&String::from_utf8_lossy(buf)).as_bytes())?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        io::stdout().flush()
    }
}

#[cfg(test)]
mod tests {
    use super::mask;

    #[test]
    fn logs_hold_no_emails_or_player_addresses() {
        for (line, want) in [
            ("email to bob.o'brien+x@example.org failed: 550 <bob@example.org>: unknown", "email to @example.org failed: 550 <@example.org>: unknown"),
            ("email=bob@x.org, zoë@x.org", "email=@x.org, @x.org"),
            ("nex 81.2.69.142:50123 pid 5: 21/41 -> OK", "nex 81.2.x.x:50123 pid 5: 21/41 -> OK"),
            ("prudp:/address=81.2.69.142;port=5;natf=0", "prudp:/address=81.2.x.x;port=5;natf=0"),
            (r#"error="a\n2001:db8:1::5 é2001:db8:1::5""#, r#"error="a\n2001:db8::x é2001:db8::x""#),
            ("dropping 81.2.69.142.", "dropping 81.2.x.x."),
            ("[::ffff:81.2.69.142]:5 [2001:db8:1::5]:443 peer:2001:db8:1:2:3:4:5:6", "[::ffff:81.2.x.x]:5 [2001:db8::x]:443 peer:2001:db8::x"),
            ("\x1b81.2.69.142 bob@x.org m, \x1b[81.2.69.142m \x1b[", "\x1b81.2.x.x @x.org m, \x1b[81.2.x.xm \x1b["),
            (r#"error="a\n81.2.69.142 é81.2.69.142""#, r#"error="a\n81.2.x.x é81.2.x.x""#),
            ("\x1b[2mpeer\x1b[0m\x1b[2m=\x1b[0m81.2.69.142 \x1b[3mto\x1b[0m\x1b[2m=\x1b[0mbob@x.org", "\x1b[2mpeer\x1b[0m\x1b[2m=\x1b[0m81.2.x.x \x1b[3mto\x1b[0m\x1b[2m=\x1b[0m@x.org"),
        ] {
            assert_eq!(mask(line), want);
        }
        for same in [
            "2026-12-31T19:27:06.123456Z  INFO rustendo::account: listening on [::]:443, 0.0.0.0:80, 127.0.0.1:8080 and 172.18.0.1:4443",
            "firmware 23.6.0, title 0100c2500fc20000, a::b, id 5b29d9c, 12:34:56, @ 5",
            "",
        ] {
            assert_eq!(mask(same), same);
        }
    }

    #[test]
    fn binary_data_is_masked_whatever_surrounds_the_address() {
        for before in 0..=255u8 {
            // A digit or dot in front makes it another number, and an @ makes it an email's domain.
            if before.is_ascii_digit() || b".@".contains(&before) {
                continue;
            }
            let data = [b"\x1b\xff", &[before][..], b"81.2.69.142", &[0xe9, 0, 0xff]].concat();
            let want = [b"\x1b\xff", &[before][..], b"81.2.x.x", &[0xe9, 0, 0xff]].concat();
            assert_eq!(super::mask_bytes(&data), want, "{before:#x}");
        }
    }
}
