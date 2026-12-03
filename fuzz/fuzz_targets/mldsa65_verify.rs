//! ML-DSA-65 verify with an arbitrary public key, message, context and signature.
//! Must return an error or Ok, never panic.
//!
//! Input layout: `pub_len(2, LE) pub sig_len(2, LE) sig ctx_len(1) ctx message(rest)`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqc_sig::fips204::MlDsa65Keypair;
use pqc_sig::{SigAlgorithm, SigPublicKey, Signature};

fn take<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    if data.len() < 2 {
        return None;
    }
    let n = u16::from_le_bytes([data[0], data[1]]) as usize;
    let rest = &data[2..];
    let (head, tail) = rest.split_at(n.min(rest.len()));
    *data = tail;
    Some(head)
}

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    let Some(public) = take(&mut rest) else {
        return;
    };
    let Some(signature) = take(&mut rest) else {
        return;
    };
    let Some((&ctx_len, rest)) = rest.split_first() else {
        return;
    };
    let (ctx, message) = rest.split_at((ctx_len as usize).min(rest.len()));

    let pk = SigPublicKey::new(SigAlgorithm::MlDsa65, public.to_vec());
    let sig = Signature::new(SigAlgorithm::MlDsa65, signature.to_vec());
    let _ = MlDsa65Keypair::verify(&pk, message, &sig);
    let _ = MlDsa65Keypair::verify_ctx(&pk, ctx, message, &sig);
});
