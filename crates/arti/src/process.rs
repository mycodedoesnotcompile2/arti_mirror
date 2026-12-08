//! Code to adjust process-related parameters.

use tracing::error;

use crate::ArtiConfig;

/// Set our current maximum-file limit to a large value, if we can.
///
/// Since we're going to be used as a proxy, we're likely to need a
/// _lot_ of simultaneous sockets.
///
/// # Limitations
///
/// This doesn't actually do anything on windows.
#[cfg_attr(feature = "experimental-api", visibility::make(pub))]
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub(crate) fn use_max_file_limit(config: &ArtiConfig) {
    use tor_bin_common::process::file_limit::{get_max, raise_max, Error, RaiseAction};

    // TODO: This "raise max file limit" behaviour doesn't match the description of
    // `system.max_files`.
    // https://gitlab.torproject.org/tpo/core/arti/-/work_items/2930
    let result = (|| {
        // Bound the max requested open file limit by the hard limit so that we'll try
        // to raise it as much as we are allowed.
        let (_soft_lim, hard_lim) = get_max()?;
        let requested = config.system.max_files.min(hard_lim);
        raise_max(requested)
    })();

    match result {
        Ok(RaiseAction::Changed(n)) => tracing::debug!("Increased process file limit to {n}"),
        Ok(RaiseAction::AlreadyEnough(n)) => tracing::debug!("Process file limit of {n} was already large enough"),
        // We don't show a louder message for unsupported platforms because
        // `config.system.max_files` has a default value even on unsupported platforms.
        Err(Error::NotSupported) => tracing::debug!("Changing the file limit is not supported on this platform"),
        Err(Error::HardLimit) => {
            // There is a race where another process could change our hard limit
            // and cause us to have this error.
            const MSG: &str = "Failed to increase the file limit since it exceeded the hard limit; \
                               did an external process change our limit?";
            tracing::warn!("{MSG}");
        }
        Err(Error::Failed(e)) => tor_error::warn_report!(e, "Error while increasing file limit"),
    }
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
