use auth_core::{DecodeError, Scheme, evaluate_with};
use auth_fixtures::{Corpus, decode, input, oracle};
use std::collections::HashSet;

#[test]
fn diverse_corpus_and_batch_statements_match_independent_oracle() {
    let corpus: Corpus =
        serde_json::from_str(include_str!("../../../fixtures/auth/corpus.json")).unwrap();
    assert_eq!(corpus.entries.len(), 8);
    for select in [
        |e: &auth_fixtures::Entry| e.message.clone(),
        |e: &auth_fixtures::Entry| e.lean_identity.clone(),
        |e: &auth_fixtures::Entry| e.ecdsa_identity.clone(),
    ] {
        assert_eq!(
            corpus
                .entries
                .iter()
                .map(select)
                .collect::<HashSet<_>>()
                .len(),
            8
        );
    }
    for scheme in [Scheme::EcdsaRecover, Scheme::LeanSphincs] {
        for batch in [1, 8, 32, 128] {
            let json = input(&corpus, scheme, batch, "valid");
            let bytes = decode(json["input"][0].as_str().unwrap());
            let output = evaluate_with(&bytes[1..], oracle).unwrap();
            assert_eq!(output.accepted, batch as u32);
            assert_eq!(
                json["witness_bytes"],
                12 + batch
                    * (68
                        + if scheme == Scheme::EcdsaRecover {
                            65
                        } else {
                            7740
                        })
            );
        }
        for case in [
            "wrong-identity",
            "flipped-message",
            "flipped-signature",
            "truncated",
            "extended",
        ] {
            input(&corpus, scheme, 8, case);
        }
    }
}

#[test]
fn malformed_envelopes_and_statement_binding() {
    let corpus: Corpus =
        serde_json::from_str(include_str!("../../../fixtures/auth/corpus.json")).unwrap();
    let value = input(&corpus, Scheme::EcdsaRecover, 1, "valid");
    let bytes = decode(value["input"][0].as_str().unwrap());
    let wire = &bytes[1..];
    for len in 0..wire.len() {
        assert!(evaluate_with(&wire[..len], oracle).is_err());
    }
    let mut bad = wire.to_vec();
    bad.push(0);
    assert_eq!(evaluate_with(&bad, oracle), Err(DecodeError::Trailing));
    for (offset, val, expected) in [
        (4, 0, DecodeError::Scheme),
        (8, 0, DecodeError::Batch),
        (8, 129, DecodeError::Batch),
        (76, u32::MAX, DecodeError::SignatureLength),
    ] {
        let mut bad = wire.to_vec();
        bad[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
        assert_eq!(evaluate_with(&bad, oracle), Err(expected));
    }
    let honest = evaluate_with(wire, oracle).unwrap();
    assert_ne!(
        honest.commitment,
        evaluate_with(wire, |_, _, _, _| false).unwrap().commitment
    );
    let mut bad = wire.to_vec();
    bad[12] ^= 1;
    assert_ne!(
        honest.commitment,
        evaluate_with(&bad, oracle).unwrap().commitment
    );
    let mut bad = wire.to_vec();
    bad[44] ^= 1;
    assert_ne!(
        honest.commitment,
        evaluate_with(&bad, oracle).unwrap().commitment
    );
}
