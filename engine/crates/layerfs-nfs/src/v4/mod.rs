//! NFSv4.0 (RFC 7530) server over the same synthetic kernel and loopback TCP port.
//!
//! Serves macOS `mount_nfs -o vers=4,namedattr` alongside NFSv3 on the same
//! export listener. Named attributes (`OPENATTR`) live in bounded export memory
//! (never written to the Workspace overlay or Commits), matching LayerFS's
//! AppleDouble companion boundary while avoiding per-file `._*` RPC round-trips.
pub(crate) mod attrs;
pub(crate) mod compound;
mod ops;
pub(crate) mod state;

pub(crate) use state::V4State;

use crate::{
    kernel::{mutation::Tickets, Kernel},
    procedures::program::Policy,
    protocol::{
        rpc::{Accept, Credentials},
        xdr::{Reader, Writer},
    },
};

pub const VERSION: u32 = 4;
pub const PROCEDURES: [&str; 2] = ["V4_NULL", "V4_COMPOUND"];

/// Dispatches an NFSv4.0 call (`NULL` = 0, `COMPOUND` = 1).
#[allow(clippy::too_many_arguments)]
pub fn call(
    kernel: &Kernel,
    v4: &V4State,
    profile: &crate::profile::Profile,
    policy: Policy,
    procedure: u32,
    credentials: &Credentials,
    arguments: &mut Reader<'_>,
    out: &mut Writer,
    tickets: &mut Tickets,
    verifier: [u8; 8],
) -> Result<(), Accept> {
    match procedure {
        0 => Ok(()),
        1 => compound::execute(
            kernel,
            v4,
            profile,
            policy,
            credentials,
            arguments,
            out,
            tickets,
            verifier,
        ),
        _ => Err(Accept::ProcedureUnavailable),
    }
}

/// Returns `Some(has_heavy_read)` when a raw ONC RPC record is a read-only
/// NFSv4.0 call that can safely execute on the export's concurrent worker pool.
pub fn is_read_only_call(record: &[u8]) -> Option<bool> {
    let key = crate::protocol::rpc::peek_call_key(record)?;
    if key.0 != crate::procedures::program::PROGRAM || key.1 != VERSION {
        return None;
    }
    match key.2 {
        0 => Some(false),
        1 => compound::peek_read_only(record),
        _ => None,
    }
}
