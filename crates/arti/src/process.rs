//! Code to adjust process-related parameters.

use tracing::error;

use crate::ArtiConfig;

/// Set our current maximum-file limit to a large value, if we can.
///
/// Since we're going to be used as a proxy, we're likely to need a
/// _lot_ of simultaneous sockets.
///
/// Any errors are logged and ignored.
///
/// # Limitations
///
/// This doesn't actually do anything on windows.
#[cfg_attr(feature = "experimental-api", visibility::make(pub))]
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub(crate) fn use_max_file_limit(config: &ArtiConfig) {
    // TODO: This "raise max file limit" behaviour doesn't match the description of
    // `system.max_files`.
    // https://gitlab.torproject.org/tpo/core/arti/-/work_items/2930

    cfg_if::cfg_if! {
        if #[cfg(unix)] {
            if let Err(e) = use_max_file_limit_unix(config.system.max_files) {
                tor_error::warn_report!(e, "Error while increasing file limit");
            }
        } else {
            tracing::debug!("Changing the file limit is not supported on this platform");
        }
    }
}

/// A unix-specific implementation of [`use_max_file_limit()`].
#[cfg(unix)]
fn use_max_file_limit_unix(requested: u64) -> std::io::Result<()> {
    use rlimit::Resource;

    let (soft_lim, hard_lim) = Resource::NOFILE.get()?;

    // If the limit is higher than requested, nothing to do.
    if requested <= soft_lim {
        tracing::debug!("Process file limit of {soft_lim} was already large enough");
        return Ok(());
    }

    if requested <= hard_lim {
        Resource::NOFILE.set(requested, hard_lim)?;
        tracing::debug!("Process file limit increased to {requested}");
    } else {
        // We can't set the soft limit higher than the hard limit.
        Resource::NOFILE.set(hard_lim, hard_lim)?;
        tracing::debug!("Requested file limit {requested} was larger than the hard limit, \
                         so increased only to {hard_lim}");
    }

    Ok(())
}

/// Check that we are not running as "root".
///
/// If we are, give an error message, and exit.
pub(crate) fn exit_if_root() {
    if running_as_root() {
        error!(
            "You are running Arti as root. You don't need to, and \
             you probably shouldn't. \
             To run as root anyway, set application.allow_running_as_root."
        );
        std::process::exit(1);
    }
}

/// Return true if we seem to be running as root.
fn running_as_root() -> bool {
    #[cfg(target_family = "unix")]
    unsafe {
        libc::geteuid() == 0
    }
    #[cfg(not(target_family = "unix"))]
    false
}

/// Return an async stream that reports an event whenever we get a `SIGHUP`
/// signal.
///
/// Note that the signal-handling backend can coalesce signals; this is normal.
#[cfg(target_family = "unix")]
pub(crate) fn sighup_stream() -> crate::Result<impl futures::Stream<Item = ()>> {
    cfg_if::cfg_if! {
        if #[cfg(feature="tokio")] {
            use tokio_crate::signal::unix as s;
            let mut signal = s::signal(s::SignalKind::hangup())?;
            Ok(futures::stream::poll_fn(move |ctx| signal.poll_recv(ctx)))
        } else if #[cfg(feature="async-std")] {
            use async_signal::{Signal, Signals};
            use futures::stream::StreamExt as _;
            let signals = Signals::new(&[Signal::Hup])?;
            Ok(signals.map(|_| ()))
        } else {
            // Not backend, so we won't ever get a SIGHUP.
            Ok(futures::stream::pending())
        }
    }
}
