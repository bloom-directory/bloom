/// The pay-word list and the card-secret predicate, substituted into the page scripts.
/// The agent may click and type on shop pages; `act.js` refuses pay-word
/// controls and card or password fields. Both tests are heuristics: a card is
/// released only after the person approves it with a passkey.
pub(crate) fn prepare(source: &str) -> String {
    source
        .replace("BLOOM_PAY_WORDS", include_str!("pay-words.js").trim())
        .replace("BLOOM_CARD_SECRET", include_str!("card-secret.js").trim())
}
