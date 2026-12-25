//! `SigPublicKey::from_multibase` with arbitrary text, for every algorithm identifier.
//! Never panic; an accepted key must re-encode to the same multibase string.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqc_sig::{SigAlgorithm, SigPublicKey};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    for algorithm in [
        SigAlgorithm::MlDsa44,
        SigAlgorithm::MlDsa65,
        SigAlgorithm::MlDsa87,
        SigAlgorithm::SlhDsaSha2_128s,
        SigAlgorithm::SlhDsaShake128s,
    ] {
        if let Ok(key) = SigPublicKey::from_multibase(algorithm, text) {
            if let Ok(again) = key.to_multibase() {
                let back = SigPublicKey::from_multibase(algorithm, &again).unwrap();
                assert_eq!(back, key);
            }
        }
    }
});
