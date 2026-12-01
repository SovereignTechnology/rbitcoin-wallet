//! Coin selection: a port of `core:src/wallet/coinselection.h` and `core:src/wallet/coinselection.cpp` at v32.1, with
//! what they need of Core's fee rates and of its random numbers (`spec/03-wallet-engine.md` WE-002).
//!
//! | Module | Core |
//! |---|---|
//! | [`feefrac`], [`feerate`] | `FeeFrac`, `CFeeRate` (`core:src/util/feefrac.h`, `core:src/policy/feerate.cpp`) |
//! | [`output`] | `COutput`, `OutputSet` |
//! | [`group`] | `OutputGroup`, `CoinEligibilityFilter`, `CoinSelectionParams`, `OutputGroupTypeMap` |
//! | [`result`] | `SelectionResult`, `SelectionAlgorithm` |
//! | [`bnb`], [`coin_grinder`], [`srd`], [`knapsack`] | the four algorithms |
//! | [`change`] | `GenerateChangeTarget` |
//! | [`random`], `chacha20` | `FastRandomContext` (`core:src/random.h`, `core:src/crypto/chacha20.cpp`) |
//! | [`order`] | `std::shuffle`, `std::sort` and `std::priority_queue`, as Core's Linux releases have them |
//!
//! Not here: which coins the wallet may spend, how they are grouped, which algorithms run and in which order
//! (`core:src/wallet/spend.cpp`). That is the wallet's.
//!
//! Source locations are written `core:src/wallet/coinselection.cpp:115`: a path and line in the v32.1 tree.
//!
//! # The same selection as Core
//!
//! An algorithm here gives what Core's gives for the same groups in the same order, the same parameters and the same
//! random numbers. The library draws none: the caller makes a [`FastRandomContext`] from 32 bytes, as Core does from
//! the operating system's. Three things in Core's code are left to the C++ library by the standard, and here they are
//! what libstdc++ does, the library of Core's Linux releases: the order `std::shuffle` gives for a stream of random
//! numbers, the order `std::sort` leaves equal elements in, and which of equal elements a `std::priority_queue` gives
//! up first. A Core built with another library (its macOS releases have libc++) can take other coins of the same
//! worth from the same random numbers. The [`order`] module has the details.
//!
//! # Numbers
//!
//! Amounts are `i64` satoshis as in Core. Core's code adds and subtracts them unchecked, which is right for any amount
//! that can exist and undefined where a sum leaves 64 bits. Here sums within an algorithm are made in 128 bits, so they
//! are exact, and a value that is stored or returned stops at the limits of `i64`. Weights are `int` in Core and `i64`
//! here. There is no floating point, here or in Core's code.
//!
//! # Where Core asserts
//!
//! No function panics. Where Core's process would end with an assertion, the call is refused with a [`Violation`] and
//! changes nothing, but that the groups may be in another order.
//!
//! # Privacy
//!
//! The coins of a wallet are private (`spec/06-security.md` SE-001). `Debug` of a type that holds coins gives numbers of
//! them and nothing about them, `Debug` of a random context gives nothing, and no error text holds a part of its input.
//! The random numbers decide which of the wallet's coins are seen together and how much change there is, so the caller
//! must seed a context from the operating system and never use one twice.

pub mod bnb;
mod chacha20;
pub mod change;
pub mod coin_grinder;
mod error;
pub mod feefrac;
pub mod feerate;
pub mod group;
pub mod knapsack;
pub mod order;
pub mod output;
pub mod random;
pub mod result;
mod search;
pub mod srd;

pub use bnb::select_coins_bnb;
pub use change::{CHANGE_LOWER, CHANGE_UPPER, generate_change_target};
pub use coin_grinder::coin_grinder;
pub use error::{MAX_WEIGHT_EXCEEDED, SelectionError, Violation};
pub use feefrac::FeeFrac;
pub use feerate::{FeeRate, FeeRateFormat};
pub use group::{
    CoinEligibilityFilter, CoinSelectionParams, FilteredOutputGroups, Groups, OutputGroup,
    OutputGroupTypeMap, OutputType,
};
pub use knapsack::knapsack_solver;
pub use output::{Output, OutputSet, Utxo};
pub use random::FastRandomContext;
pub use result::{SelectionAlgorithm, SelectionResult, least_waste};
pub use search::TOTAL_TRIES;
pub use srd::select_coins_srd;

/// `WITNESS_SCALE_FACTOR` (`core:src/consensus/consensus.h:21`): the weight units of one virtual byte.
pub const WITNESS_SCALE_FACTOR: i64 = 4;

/// A 128-bit sum as an `i64`, at the limit where it does not fit.
pub(crate) fn clamp(sum: i128) -> i64 {
    i64::try_from(sum).unwrap_or(if sum < 0 { i64::MIN } else { i64::MAX })
}
