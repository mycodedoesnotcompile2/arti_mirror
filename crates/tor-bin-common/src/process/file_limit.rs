//! Adjust the number of allowed open files (see `RLIMIT_NOFILE` on Linux).

use std::io::ErrorKind;

#[cfg(unix)]
use rlimit::Resource;

/// Attempt to raise the open file limit.
///
/// If `requested` is lower or equal to the existing soft limit,
/// then this is a no-op and the existing limit is returned.
/// Otherwise returns the new limit.
pub fn raise_max(requested: u64) -> Result<RaiseAction, Error> {
    // There's a TOCTOU race here, but there's not much we can do about it.
    let (soft_lim, _hard_lim) = get_max()?;

    if requested <= soft_lim {
        // Nothing to do.
        return Ok(RaiseAction::AlreadyEnough(soft_lim));
    }

    set_max(requested)?;
    Ok(RaiseAction::Changed(requested))
}

/// The action that was taken when attempting to raise the open file limit.
#[allow(clippy::exhaustive_enums)]
pub enum RaiseAction {
    /// The limit was changed to the inner value.
    Changed(u64),
    /// The limit was not changed because it was already as high as requested.
    /// This contains the existing value.
    AlreadyEnough(u64),
}

/// Attempt to get the open file limits.
///
/// This returns the soft and hard limits respectively.
/// The soft limit is the current limit,
/// and the hard limit is the maximum that the soft limit can be raised to.
/// See 'prlimit(2)'.
pub fn get_max() -> Result<(u64, u64), Error> {
    #[cfg(not(unix))]
    {
        Err(Error::NotSupported)
    }
    #[cfg(unix)]
    {
        if !Resource::NOFILE.is_supported() {
            return Err(Error::NotSupported);
        }

        match Resource::NOFILE.get() {
            Ok((soft_lim, hard_lim)) => Ok((soft_lim, hard_lim)),
            Err(e) if e.kind() == ErrorKind::InvalidInput => {
                // getrlimit(2):
                // > EINVAL - The value specified in resource is not valid;
                // > or, for setrlimit() or prlimit(): rlim->rlim_cur was greater than
                // > rlim->rlim_max.
                Err(Error::NotSupported)
            }
            Err(e) => Err(Error::Failed(e)),
        }
    }
}

/// Attempt to set the open file limit to `num`.
#[cfg_attr(not(unix), allow(unused_variables))]
pub fn set_max(num: u64) -> Result<(), Error> {
    #[cfg(not(unix))]
    {
        Err(Error::NotSupported)
    }
    #[cfg(unix)]
    {
        if !Resource::NOFILE.is_supported() {
            return Err(Error::NotSupported);
        }

        // We need to know the current hard limit so we can use it in `set()`.
        // If `NOFILE` isn't valid on this platform, we'd expect this to fail.
        let (_, hard_lim) = get_max()?;

        if num > hard_lim {
            return Err(Error::HardLimit);
        }

        // There's a TOCTOU race here, but there's not much we can do about it.
        Resource::NOFILE.set(num, hard_lim).map_err(Error::Failed)
    }
}

/// An error when getting or setting the open file limit.
// It's nice to be able to match on all of the error types,
// and this crate will hopefully never be stable so we don't need to worry about semver breakage.
#[allow(clippy::exhaustive_enums)]
pub enum Error {
    /// The operation is not supported on this platform.
    NotSupported,
    /// The requested limit would exceed the hard limit.
    HardLimit,
    /// The operation failed.
    Failed(std::io::Error),
}
