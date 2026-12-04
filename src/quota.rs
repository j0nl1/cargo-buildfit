use crate::config::QuotaEnforcement;
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rejection {
    HardQuotaUnavailable,
    UnqualifiedScope,
    InventoryIncomplete,
    Capacity {
        measured: u64,
        reserved: u64,
        requested: u64,
        quota: u64,
    },
}
impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HardQuotaUnavailable => write!(
                f,
                "hard-quota-unavailable: this Buildfit version has no verified filesystem quota backend on this platform; no build started. A compiler can exceed an admission estimate. Use an externally enforced output quota with a qualified backend, or explicitly select quota-enforcement = 'admission' to accept cooperative limits"
            ),
            Self::UnqualifiedScope => write!(
                f,
                "quota-scope-unqualified: cannot identify all repository outputs for this invocation; use a registered checkout, Cargo.lock and a supported in-checkout target layout; no build started"
            ),
            Self::InventoryIncomplete => write!(
                f,
                "quota-inventory-incomplete: an exact output total is unavailable; inspect the root diagnostics, increase the bounded inventory budget or reduce the managed scope"
            ),
            Self::Capacity {
                measured,
                reserved,
                requested,
                quota,
            } => write!(
                f,
                "quota-capacity-exceeded: {measured} allocated output bytes + {reserved} live reserved bytes + {requested} requested bytes exceed {quota} quota bytes. Protected/live, recent or unowned output and maintenance budgets can prevent reclamation. Release consumers/reservations, adjust retention budgets or increase quota"
            ),
        }
    }
}
impl std::error::Error for Rejection {}

pub fn require_backend(mode: QuotaEnforcement) -> Result<(), Rejection> {
    match mode {
        QuotaEnforcement::Strict => Err(Rejection::HardQuotaUnavailable),
        QuotaEnforcement::Admission => Ok(()),
    }
}

pub fn admit(
    complete: bool,
    measured: u64,
    reserved: u64,
    requested: u64,
    quota: u64,
) -> Result<(), Rejection> {
    if !complete {
        return Err(Rejection::InventoryIncomplete);
    }
    if u128::from(measured) + u128::from(reserved) + u128::from(requested) > u128::from(quota) {
        return Err(Rejection::Capacity {
            measured,
            reserved,
            requested,
            quota,
        });
    }
    Ok(())
}
