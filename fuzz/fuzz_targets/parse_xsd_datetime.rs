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
        // over into year 10000, which the grammar cannot name on the way back.
        // `time.rs` pins that boundary as a unit test; it is not a round trip
        // this can require.
        const YEAR_10000: i64 = 253_402_300_800;
        if t < YEAR_10000 {
            assert_eq!(
                parse_xsd_datetime(&format_xsd_datetime(t)),
                Some(t),
                "{s:?} parsed to {t} but does not round-trip"
            );
        }
    }
});
