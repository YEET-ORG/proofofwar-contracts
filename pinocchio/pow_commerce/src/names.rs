//! Texts for the logs (see `pow_kit::log`).
use pow_kit::log::{self, Text};

/// Instruction names by tag. Tags 3, 12 and 15 are retired; here they name the payment forms of
/// tag 17 (tag 8 is the SOL form). The explorer IDL repeats them
/// (`ServerBun/scripts/build-commerce-idl.ts`).
const NAMES: &[u8] = b"Initialize\0BindAccount\0PublishOffer\0BuyWithSol\0DefineItem\0\
DefineProduct\0DeliverPurchase\0RedeemResources\0BuyWithSol\0ConfigureCreator\0SelectCreator\0\
ClaimCreatorSol\0BuyWithCreator\0ClearCreator\0ConfigureCurrency\0BuyWithToken\0\
ClaimCreatorTokens\0Buy\0\0\0LinkLootbox\0OpenBox\0GrantReward\0AwardBox\0DeliverGemOrder\0\
CancelGemOrder\0RecordDelivery\0\0\0\0SetPause\0ProposeRole\0AcceptRole\0CancelRole\0SwitchLootbox\0";
/// Item kinds, zero-terminated.
const KINDS: [[u8; 10]; 6] = [
    *b"gems\0\0\0\0\0\0",
    *b"gold\0\0\0\0\0\0",
    *b"elixir\0\0\0\0",
    *b"hero skin\0",
    *b"scenery\0\0\0",
    *b"loot box\0\0",
];

/// Name of an item kind.
pub fn kind(kind: u8) -> Text {
    Text::row(&KINDS[(kind as usize).min(5)])
}
/// Logs the name of the instruction, also when it is then rejected.
pub fn instruction(data: &[u8]) {
    match data {
        [17, payment @ (3 | 12 | 15), ..] => log::instruction(NAMES, *payment),
        [tag, ..] => log::instruction(NAMES, *tag),
        [] => (),
    }
}
