#![no_main]
//! Totality and self-consistency of the hand-written `xs:dateTime` parser.
//!
//! It is reached from four attributes of a signed assertion (`Conditions`'
//! two bounds and the bearer confirmation's two), it indexes raw bytes and then
//! slices at byte 19, and it does its own civil-date arithmetic under
//! `overflow-checks` -- so "returns `None` instead of panicking" is a property
//! worth buying cheaply.

use libfuzzer_sys::fuzz_target;
use ocserv_samld::time::{format_xsd_datetime, parse_xsd_datetime};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    if let Some(t) = parse_xsd_datetime(s) {
        // Anything that parses must round-trip through the formatter, which is
        // the only check that the civil-date arithmetic is self-inverse rather
        // than merely total.
        //
        // Bounded by the formatter's own domain: `xs:dateTime` years here are
        // four digits, and a UTC offset can carry `9999-12-31T23:59:59-14:00`
        // over into year 10000, or `0000-01-01T00:00:00+14:00` back before
        // year 0000, neither of which the grammar can name on the way back.
        // `time.rs` pins both boundaries as unit tests; they are not round
        // trips this can require.
        const YEAR_0000: i64 = -62_167_219_200;
        const YEAR_10000: i64 = 253_402_300_800;
        if (YEAR_0000..YEAR_10000).contains(&t) {
            assert_eq!(
                parse_xsd_datetime(&format_xsd_datetime(t)),
                Some(t),
                "{s:?} parsed to {t} but does not round-trip"
            );
        }
    }
});
