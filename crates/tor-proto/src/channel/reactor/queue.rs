//! This file contains various cell queue related code for the channel reactor.

use derive_deftly::Deftly;

use tor_cell::chancell::msg::{AnyChanMsg, Destroy, DestroyReason};
use tor_cell::chancell::{AnyChanCell, CircId};
use tor_memquota::derive_deftly_template_HasMemoryCost;

use crate::circuit::celltypes::CreateResponse;

/// Circuit cell that the channel reactor generated and will be queued to be sent on the
/// channel outbound sink once ready.
///
/// Only keep the fields needed to build an [`AnyChanCell`] so we keep this enum as small
/// as possible.
#[derive(Debug, Deftly)]
#[derive_deftly(HasMemoryCost)]
pub(super) enum ReactorGeneratedCell {
    /// A DESTROY for a circuit that we are closing.
    Destroy(#[deftly(has_memory_cost(copy))] CircId, DestroyReason),
    /// The response for a CREATE2/CREATE_FAST.
    CreateResponse(#[deftly(has_memory_cost(copy))] CircId, CreateResponse),
}

impl From<ReactorGeneratedCell> for AnyChanCell {
    fn from(cell: ReactorGeneratedCell) -> AnyChanCell {
        let (circid, msg): (CircId, AnyChanMsg) = match cell {
            ReactorGeneratedCell::Destroy(circid, reason) => (circid, Destroy::new(reason).into()),
            ReactorGeneratedCell::CreateResponse(circid, response) => (circid, response.into()),
        };
        AnyChanCell::new(Some(circid), msg)
    }
}
