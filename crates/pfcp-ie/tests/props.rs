//! Property tests of the leaf IE codecs, over every implemented IE type: any value is read without a panic, what is read and written
//! is a fixed point, and a strictly valid value is read the same by the lenient decoder. Values that are cut or have a byte changed
//! are the interesting inputs (the codecs are length and flag driven), so the generators start from a valid value of the type.

use pfcp_ie::{IMPLEMENTED, roundtrip_value, sample_value, strict_value};
use proptest::prelude::*;

fn ie_type() -> impl Strategy<Value = u16> {
    proptest::sample::select(IMPLEMENTED.iter().map(|(t, _)| *t).collect::<Vec<_>>())
}

fn check_fixed_point(ie_type: u16, value: &[u8]) -> Result<(), TestCaseError> {
    if let Some(Ok(once)) = roundtrip_value(ie_type, value) {
        let twice = roundtrip_value(ie_type, &once).expect("the type is known");
        prop_assert_eq!(
            twice.as_ref().ok(),
            Some(&once),
            "IE {}: not a fixed point",
            ie_type
        );
    }
    if let Some(strict) = strict_value(ie_type, value) {
        let lenient = roundtrip_value(ie_type, value)
            .expect("known")
            .expect("a valid value is accepted");
        prop_assert_eq!(
            strict,
            lenient,
            "IE {}: strict and lenient decoding disagree",
            ie_type
        );
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn any_value_of_any_type_is_read_without_panic_and_is_a_fixed_point(
        t in ie_type(),
        value in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        check_fixed_point(t, &value)?;
    }

    #[test]
    fn a_valid_value_with_a_changed_octet_is_read_without_panic(
        t in ie_type(),
        at in any::<proptest::sample::Index>(),
        with in any::<u8>(),
    ) {
        let mut v = sample_value(t).expect("every implemented type has a sample");
        if !v.is_empty() {
            let i = at.index(v.len());
            v[i] = with;
        }
        check_fixed_point(t, &v)?;
    }

    #[test]
    fn a_valid_value_that_is_cut_or_extended_is_read_without_panic(
        t in ie_type(),
        cut in any::<proptest::sample::Index>(),
        extra in proptest::collection::vec(any::<u8>(), 0..8),
    ) {
        let v = sample_value(t).expect("every implemented type has a sample");
        let n = cut.index(v.len() + 1);
        check_fixed_point(t, &v[..n])?;
        // octets after the defined ones are extension octets and tolerated, or the value is refused; never a panic
        let mut longer = v.clone();
        longer.extend_from_slice(&extra);
        check_fixed_point(t, &longer)?;
    }
}

#[test]
fn every_implemented_type_has_a_valid_sample_that_is_a_fixed_point() {
    for (t, name) in IMPLEMENTED {
        let v = sample_value(*t).unwrap_or_else(|| panic!("no sample for {name}"));
        let once = roundtrip_value(*t, &v)
            .unwrap()
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(roundtrip_value(*t, &once).unwrap().unwrap(), once, "{name}");
        assert_eq!(strict_value(*t, &v), Some(once), "{name}");
    }
}
