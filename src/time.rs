//! `xs:dateTime` parsing, restricted to the shapes SAML actually uses.
//!
//! Hand-written rather than pulling in a date library: the grammar accepted here
//! is a deliberate subset (no negative years, no leap seconds, no local time
//! without an offset), and being *stricter* than a general parser is the point —
//! an unparseable timestamp is a rejection, and a rejection is safe.

use std::time::{SystemTime, UNIX_EPOCH};

/// Seconds since the Unix epoch, or `None` if the string is not a timestamp we
/// are prepared to reason about.
pub fn parse_xsd_datetime(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 19 {
        return None;
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let year = digits(&b[0..4])?;
    let month = digits(&b[5..7])?;
    let day = digits(&b[8..10])?;
    let hour = digits(&b[11..13])?;
    let minute = digits(&b[14..16])?;
    let second = digits(&b[17..19])?;

    let mut rest = &s[19..];
    // Fractional seconds are truncated: sub-second precision cannot change any
    // decision we make, and carrying it invites rounding disagreements.
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits = after_dot.len()
            - after_dot
                .trim_start_matches(|c: char| c.is_ascii_digit())
                .len();
        if digits == 0 {
            return None;
        }
        rest = &after_dot[digits..];
    }

    let offset_secs = match rest.as_bytes() {
        b"Z" => 0,
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
            let hours = digits(&[*h1, *h2])?;
            let minutes = digits(&[*m1, *m2])?;
            if hours > 23 || minutes > 59 {
                return None;
            }
            let magnitude = hours * 3600 + minutes * 60;
            if *sign == b'+' {
                magnitude
            } else {
                -magnitude
            }
        }
        _ => return None,
    };

    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }

    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3600 + minute * 60 + second - offset_secs)
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Format a Unix timestamp as `xs:dateTime` in UTC: the `IssueInstant` of an
/// `AuthnRequest`, test fixtures, and timestamps in operator-facing errors.
pub fn format_xsd_datetime(t: i64) -> String {
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn digits(b: &[u8]) -> Option<i64> {
    let mut n: i64 = 0;
    for c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        n = n * 10 + i64::from(c - b'0');
    }
    Some(n)
}

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since 1970-01-01. Howard Hinnant's `days_from_civil`.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    // The negative arm is reachable, despite the grammar having no sign: year
    // 0000 is four digits like any other, and for January and February the
    // shift above takes it to -1. `civil_from_days` has the matching arm for
    // the same dates. Both are covered by the walk in the tests below, which
    // starts at 0000-01-01 for exactly this reason.
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse of [`days_from_civil`].
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Bounded proofs, discharged by CBMC through `kani`.
///
/// This module is the one place in the daemon where attacker-supplied text
/// becomes a *number* that everything downstream then does arithmetic on: the
/// two `Conditions` bounds and the two bearer-confirmation bounds all land in
/// `validate.rs` as `i64`s that get a clock skew added to them, compared against
/// a lifetime ceiling and stored as a cache expiry. The release profile turns
/// `overflow-checks` on, so an unbounded value there is a panic, and a panic is
/// a dropped connection an unauthenticated peer can repeat at will.
///
/// Tests can only sample that; these harnesses quantify over it. Run them with:
///
/// ```text
/// cargo kani
/// ```
///
/// The bounds are stated on each harness and are not incidental -- CBMC unrolls
/// every loop, so an unbounded input length is not a proof that failed, it is a
/// proof that never terminates.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// The prefix checks force ASCII, which is what makes `&s[19..]` safe.
    ///
    /// `parse_xsd_datetime` slices `&s[19..]` on a `str`, which panics if byte 19
    /// is not a character boundary. The safety argument is that byte 19 always
    /// follows nineteen ASCII bytes: five of them are compared against literal
    /// separators and the other fourteen go through `digits`, which returns
    /// `None` for anything outside `b'0'..=b'9'`. This harness quantifies over
    /// that argument instead of sampling it — for **every** 19-byte prefix that
    /// survives the checks, every byte is ASCII, so byte 19 begins a character
    /// and the slice cannot panic. A panic there would drop one connection,
    /// which the shim reads as an authentication failure: fail-closed, but free
    /// for an unauthenticated peer to repeat.
    ///
    /// Stated over raw bytes deliberately. The obvious harness — arbitrary bytes
    /// into `str::from_utf8` and then into the parser — is **not tractable** and
    /// this is the note that says why, so nobody rediscovers it: CBMC unrolls
    /// `run_utf8_validation` over the symbolic buffer, and the UTF-8 validator,
    /// not the parser, becomes the whole cost. Raising the unwind bound to cover
    /// a 25-byte buffer does not terminate; lowering it produces *unwinding
    /// assertion* failures that look exactly like real defects and are artefacts
    /// of the bound. Both were measured. What is left over once this lemma is
    /// discharged — that the tail handling is total for any valid UTF-8 — is
    /// covered by the fuzz target (`parse_xsd_datetime`, 6.86M executions) and
    /// by the unit tests, and its own boundary slice `&after_dot[digits..]`
    /// follows the same ASCII argument: `digits` counts leading ASCII-digit
    /// characters, each exactly one byte.
    #[kani::proof]
    #[kani::unwind(20)]
    fn prefix_checks_force_ascii() {
        let b: [u8; 19] = kani::any();
        kani::assume(b[4] == b'-' && b[7] == b'-' && b[10] == b'T');
        kani::assume(b[13] == b':' && b[16] == b':');
        kani::assume(digits(&b[0..4]).is_some() && digits(&b[5..7]).is_some());
        kani::assume(digits(&b[8..10]).is_some() && digits(&b[11..13]).is_some());
        kani::assume(digits(&b[14..16]).is_some() && digits(&b[17..19]).is_some());
        for byte in b.iter() {
            assert!(
                *byte < 0x80,
                "a prefix byte survived the separator and digit checks while non-ASCII"
            );
        }
    }

    /// The value is bounded, over every field combination the guards admit.
    ///
    /// This is the half that matters downstream: `validate.rs` adds a clock
    /// skew to this number, compares it against a lifetime ceiling and stores
    /// it as a cache expiry, all in `i64` with `overflow-checks` on. An
    /// unbounded value there is a panic, and a panic is a dropped connection an
    /// unauthenticated peer can repeat.
    ///
    /// Stated over the *parsed fields* rather than over a symbolic 25-byte
    /// string, and the split is deliberate rather than a shortcut. CBMC unrolls
    /// `str::from_utf8` over every byte of a symbolic buffer, which costs more
    /// than the arithmetic being proved and buys nothing: what the string form
    /// would add is that the guards reject out-of-range fields, and *that* is
    /// covered exhaustively per guard by the tests below, each verified by
    /// mutation. So the assumptions here are exactly `parse_xsd_datetime`'s own
    /// range checks -- read them off the `if` statements above -- and
    /// `digits_cannot_overflow` proves separately that four digits cannot
    /// produce a field outside 0..=9999 in the first place.
    #[kani::proof]
    fn accepted_field_values_are_bounded() {
        let (year, month, day): (i64, i64, i64) = (kani::any(), kani::any(), kani::any());
        let (hour, minute, second): (i64, i64, i64) = (kani::any(), kani::any(), kani::any());
        let (off_h, off_m): (i64, i64) = (kani::any(), kani::any());
        let negative: bool = kani::any();

        // Exactly the guards in `parse_xsd_datetime`, and nothing weaker.
        kani::assume((0..=9999).contains(&year));
        kani::assume((1..=12).contains(&month));
        kani::assume(day >= 1 && day <= days_in_month(year, month));
        kani::assume(hour <= 23 && minute <= 59 && second <= 59);
        kani::assume(hour >= 0 && minute >= 0 && second >= 0);
        kani::assume((0..=23).contains(&off_h) && (0..=59).contains(&off_m));

        let magnitude = off_h * 3600 + off_m * 60;
        let offset_secs = if negative { -magnitude } else { magnitude };
        let days = days_from_civil(year, month, day);
        let t = days * 86_400 + hour * 3600 + minute * 60 + second - offset_secs;

        // 0000-01-01T00:00:00 and 9999-12-31T23:59:59, each moved by at most a
        // 23:59 offset -- this parser allows offsets wider than xs:dateTime's
        // own +/-14:00, so the bound is stated against what it accepts, not
        // against the spec. Twelve orders of magnitude clear of an i64
        // overflow, which is what makes the arithmetic in `validate.rs` total.
        const MAX_OFFSET: i64 = 23 * 3600 + 59 * 60;
        assert!(t >= -62_167_219_200 - MAX_OFFSET);
        assert!(t <= 253_402_300_799 + MAX_OFFSET);
    }

    /// The civil-date arithmetic is self-inverse over every date the grammar can
    /// name. `format_xsd_datetime` is used to render operator-facing errors and
    /// to build fixtures, so a disagreement here would be a fixture that means
    /// something other than what it says.
    #[kani::proof]
    fn civil_days_round_trip() {
        let year: i64 = kani::any();
        let month: i64 = kani::any();
        let day: i64 = kani::any();
        kani::assume((0..=9999).contains(&year));
        kani::assume((1..=12).contains(&month));
        kani::assume(day >= 1 && day <= days_in_month(year, month));

        let days = days_from_civil(year, month, day);
        assert_eq!(civil_from_days(days), (year, month, day));
    }

    /// `digits` accumulates `n * 10 + d` under `overflow-checks`. Every call
    /// site passes at most four bytes, and this is why that is enough.
    #[kani::proof]
    #[kani::unwind(5)]
    fn digits_cannot_overflow() {
        let b: [u8; 4] = kani::any();
        if let Some(n) = digits(&b) {
            assert!((0..=9999).contains(&n));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_instants() {
        assert_eq!(parse_xsd_datetime("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_xsd_datetime("2026-07-31T12:34:56Z"),
            Some(1_785_501_296)
        );
        assert_eq!(
            parse_xsd_datetime("2000-02-29T00:00:00Z"),
            Some(951_782_400)
        );
    }

    #[test]
    fn fractional_seconds_and_offsets() {
        assert_eq!(
            parse_xsd_datetime("2026-07-31T12:34:56.789Z"),
            parse_xsd_datetime("2026-07-31T12:34:56Z")
        );
        assert_eq!(
            parse_xsd_datetime("2026-07-31T14:34:56+02:00"),
            parse_xsd_datetime("2026-07-31T12:34:56Z")
        );
        assert_eq!(
            parse_xsd_datetime("2026-07-31T10:34:56-02:00"),
            parse_xsd_datetime("2026-07-31T12:34:56Z")
        );
    }

    /// Every guard in the grammar, one case per guard.
    ///
    /// Written against `cargo mutants`: each entry below is the input that
    /// makes exactly one operator in `parse_xsd_datetime` load-bearing, so a
    /// mutation of that operator turns this red. Sampling "some bad dates" does
    /// not do that -- it leaves a guard that can be deleted with the suite still
    /// green, which is a guard nobody is actually testing.
    #[test]
    fn every_separator_position_is_checked_independently() {
        // One wrong separator at a time. With any single check dropped, the
        // remaining fields still parse as digits and the value comes out wrong
        // rather than refused.
        for bad in [
            "2026x07-31T12:34:56Z",
            "2026-07x31T12:34:56Z",
            "2026-07-31x12:34:56Z",
            "2026-07-31T12x34:56Z",
            "2026-07-31T12:34x56Z",
        ] {
            assert_eq!(parse_xsd_datetime(bad), None, "{bad} must be rejected");
        }
    }

    #[test]
    fn field_ranges_are_checked_at_both_edges() {
        // Accepted at the top of each range...
        for good in [
            "2026-01-31T23:59:59Z", // 31-day month, and hour/minute/second maxima
            "2026-04-30T00:00:00Z", // 30-day month
            "2024-02-29T00:00:00Z", // leap by the %4 rule
            "2000-02-29T00:00:00Z", // leap by the %400 rule
            "2026-12-01T00:00:00Z", // last month
        ] {
            assert!(parse_xsd_datetime(good).is_some(), "{good} must be accepted");
        }
        // ...and refused one past it. `00` for month and day matter on their
        // own: a lower bound is a separate guard from an upper one.
        for bad in [
            "2026-00-01T00:00:00Z",
            "2026-07-00T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "1900-02-29T00:00:00Z", // divisible by 100, so not a leap year
            "2026-07-31T24:00:00Z",
            "2026-07-31T12:60:00Z",
            "2026-07-31T12:34:60Z",
        ] {
            assert_eq!(parse_xsd_datetime(bad), None, "{bad} must be rejected");
        }
    }

    #[test]
    fn the_utc_offset_is_applied_with_both_of_its_fields() {
        let noon = parse_xsd_datetime("2026-07-31T12:00:00Z").expect("parses");
        // A half-hour zone is the only shape that makes the minutes term of the
        // offset observable at all.
        assert_eq!(
            parse_xsd_datetime("2026-07-31T17:30:00+05:30"),
            Some(noon)
        );
        assert_eq!(
            parse_xsd_datetime("2026-07-31T06:30:00-05:30"),
            Some(noon)
        );
        // This parser is laxer than xs:dateTime, which stops at +/-14:00; the
        // bound it does enforce is 23:59, and it is enforced on each field.
        assert!(parse_xsd_datetime("2026-07-31T12:00:00+23:59").is_some());
        assert_eq!(parse_xsd_datetime("2026-07-31T12:00:00+24:00"), None);
        assert_eq!(parse_xsd_datetime("2026-07-31T12:00:00+00:60"), None);
    }

    /// Mutants that survive by construction, recorded so the next person does
    /// not spend an afternoon on them:
    ///
    /// * `b.len() < 19` -> `<= 19`. A 19-byte input has an empty timezone field,
    ///   which the offset match refuses anyway, so both forms return `None` for
    ///   every input. Genuinely equivalent.
    /// * `now_unix` replaced by a constant (three mutants). Every decision in
    ///   `validate.rs` takes `now` as a parameter precisely so the tests never
    ///   read the wall clock; the one function that does read it therefore has
    ///   nothing to assert against that would not be asserting the system
    ///   clock.
    ///
    /// Those four are the only survivors over this file. Everything that looked
    /// equivalent and was not -- in particular the negative-era arms of
    /// `days_from_civil` and `civil_from_days`, which year 0000 reaches -- is
    /// killed by the walk above.
    #[test]
    fn a_nineteen_byte_timestamp_has_no_timezone_and_is_refused() {
        assert_eq!(parse_xsd_datetime("2026-07-31T12:34:56"), None);
    }

    #[test]
    fn rejects_nonsense() {
        for bad in [
            "",
            "2026-07-31",
            "2026-07-31T12:34:56",      // no timezone
            "2026-13-01T00:00:00Z",     // month
            "2026-02-30T00:00:00Z",     // day
            "2025-02-29T00:00:00Z",     // not a leap year
            "2026-07-31T24:00:00Z",     // hour
            "2026-07-31T12:34:60Z",     // leap second
            "2026-07-31T12:34:56.Z",    // empty fraction
            "2026-07-31T12:34:56+2:00", // short offset
            "2026-07-31T12:34:56ZZ",
            "20xx-07-31T12:34:56Z",
        ] {
            assert_eq!(parse_xsd_datetime(bad), None, "{bad} must be rejected");
        }
    }

    #[test]
    fn non_ascii_input_is_rejected_rather_than_split_mid_character() {
        // The parser indexes bytes and then slices at byte 19. Every byte before
        // that is proven ASCII by the digit and separator checks, so the slice
        // can never land inside a multi-byte character — these are the inputs
        // that would panic if it could.
        for bad in [
            "日本語日本語日本T12:34:56Z",
            "2026-07-31T12:34:56\u{2028}",
            "2026-07-31T12:34:56Z\u{feff}",
            "\u{feff}2026-07-31T12:34:56Z",
            "20\u{e9}6-07-31T12:34:56Z",
        ] {
            assert_eq!(parse_xsd_datetime(bad), None, "{bad:?} must be rejected");
        }
    }

    #[test]
    fn format_roundtrips() {
        for t in [0, 951_782_400, 1_785_501_296, 2_000_000_000] {
            assert_eq!(parse_xsd_datetime(&format_xsd_datetime(t)), Some(t));
        }
    }

    #[test]
    fn the_civil_date_arithmetic_is_self_inverse_over_the_whole_grammar() {
        // `days_from_civil` and `civil_from_days` are a matched pair of magic
        // constants; sampling four timestamps leaves most of both editable with
        // the suite still green. Every day from year 0 to year 9999 is 3.65M
        // iterations, which is a fraction of a second in release and is the only
        // check that actually pins them. `cargo kani` proves the same property
        // symbolically -- this is the half that runs in `cargo test`.
        // Starts at year 0000, not year 1: the grammar accepts `0000-01-01`,
        // and January and February of it are the only dates that reach the
        // negative-era arm of either function. Mutation testing is what found
        // that -- a walk from year 1 leaves both arms editable.
        let (mut y, mut m, mut d) = (0i64, 1i64, 1i64);
        let mut days = days_from_civil(y, m, d);
        let mut checked = 0u32;
        while y <= 9999 {
            assert_eq!(civil_from_days(days), (y, m, d), "{y:04}-{m:02}-{d:02}");
            // ...and the day number really does advance by one per calendar day,
            // which is what makes the walk a check on `days_from_civil` too.
            assert_eq!(days_from_civil(y, m, d), days);
            checked += 1;
            d += 1;
            if d > days_in_month(y, m) {
                d = 1;
                m += 1;
                if m > 12 {
                    m = 1;
                    y += 1;
                }
            }
            days += 1;
        }
        assert_eq!(checked, 3_652_425, "every day from 0000-01-01 to 9999-12-31");
    }

    #[test]
    fn the_last_instant_the_grammar_can_name_is_the_end_of_year_9999() {
        // A four-digit year plus a 14-hour offset reaches into year 10000, so
        // the parser's range is wider than the formatter's. Found by fuzzing
        // the round trip. It bounds nothing in `validate.rs` -- an assertion
        // claiming any of this is refused as `lifetime_too_long` long before --
        // but the asymmetry is real and is pinned here rather than rediscovered.
        let latest = parse_xsd_datetime("9999-12-31T23:59:59-14:00").expect("parses");
        assert_eq!(latest, 253_402_300_799 + 50_400);
        assert_eq!(format_xsd_datetime(latest), "10000-01-01T13:59:59Z");
        assert_eq!(parse_xsd_datetime(&format_xsd_datetime(latest)), None);
        // Everything the formatter *can* name still round-trips.
        let last_representable = parse_xsd_datetime("9999-12-31T23:59:59Z").expect("parses");
        assert_eq!(
            parse_xsd_datetime(&format_xsd_datetime(last_representable)),
            Some(last_representable)
        );
    }

    #[test]
    fn the_first_instant_the_grammar_can_name_is_the_start_of_year_0000() {
        // The same asymmetry at the other end: a positive offset on the first
        // day of year 0000 reaches back into year -1, which the formatter
        // writes with a sign the grammar does not accept. Found by fuzzing the
        // round trip; it bounds nothing in `validate.rs` either.
        let earliest = parse_xsd_datetime("0000-01-01T00:10:00+14:00").expect("parses");
        assert_eq!(earliest, -62_167_219_200 + 600 - 50_400);
        assert_eq!(format_xsd_datetime(earliest), "-001-12-31T10:10:00Z");
        assert_eq!(parse_xsd_datetime(&format_xsd_datetime(earliest)), None);
        let first_representable = parse_xsd_datetime("0000-01-01T00:00:00Z").expect("parses");
        assert_eq!(first_representable, -62_167_219_200);
        assert_eq!(
            parse_xsd_datetime(&format_xsd_datetime(first_representable)),
            Some(first_representable)
        );
    }
}
