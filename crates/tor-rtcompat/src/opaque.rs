//! Declare a macro for making opaque runtime wrappers.
#![allow(unused)] // Can be unused if no runtimes are declared.

use derive_deftly::define_derive_deftly;

define_derive_deftly! {
/// Implement delegating implementations of the runtime traits for a type $t
/// whose member $r implements Runtime.  Used to hide the details of the
/// implementation of $t.
// XXXX ^ indent
    OpaqueRuntime for struct, expect items, beta_deftly:

    ${define MTY $( $loop_exactly_1 $ftype )}
    ${define MEMBER $( $loop_exactly_1 $fname )}

    // XXXX use $impl
    impl futures::task::Spawn for $ttype {
        // `track_caller` required for tokio-console
        #[inline]
        #[track_caller]
        fn spawn_obj(&self, future: futures::future::FutureObj<'static, ()>) -> Result<(), futures::task::SpawnError> {
            self.$MEMBER.spawn_obj(future)
        }
    }

    impl $crate::traits::Blocking for $ttype {
        type ThreadHandle<T: Send + 'static> = <$MTY as $crate::traits::Blocking>::ThreadHandle<T>;

        // `track_caller` required for tokio-console
        #[inline]
        #[track_caller]
        fn spawn_blocking<F, T>(&self, f: F) -> <$MTY as $crate::traits::Blocking>::ThreadHandle<T>
        where
            F: FnOnce() -> T + Send + 'static,
            T: Send + 'static,
        {
            self.$MEMBER.spawn_blocking(f)
        }

        // `track_caller` required for tokio-console
        #[inline]
        #[track_caller]
        fn reenter_block_on<F>(&self, future: F) -> F::Output
        where
            F: futures::Future,
            F::Output: Send + 'static
        {
            self.$MEMBER.reenter_block_on(future)
        }
    }

    impl $crate::traits::ToplevelBlockOn for $ttype {
        // `track_caller` required for tokio-console
        #[inline]
        #[track_caller]
        fn block_on<F: futures::Future>(&self, future: F) -> F::Output {
            self.$MEMBER.block_on(future)
        }

    }

    impl $crate::traits::SleepProvider for $ttype {
        type SleepFuture = <$MTY as $crate::traits::SleepProvider>::SleepFuture;
        #[inline]
        fn sleep(&self, duration: std::time::Duration) -> Self::SleepFuture {
            self.$MEMBER.sleep(duration)
        }
    }

    impl $crate::CoarseTimeProvider for $ttype {
        #[inline]
        fn now_coarse(&self) -> $crate::CoarseInstant {
            self.$MEMBER.now_coarse()
        }
    }

    #[async_trait::async_trait]
    impl $crate::traits::NetStreamProvider<std::net::SocketAddr> for $ttype {
        type Stream = <$MTY as $crate::traits::NetStreamProvider>::Stream;
        type Listener = <$MTY as $crate::traits::NetStreamProvider>::Listener;
        type ConnectOptions = <$MTY as $crate::traits::NetStreamProvider>::ConnectOptions;
        type ListenOptions = <$MTY as $crate::traits::NetStreamProvider>::ListenOptions;
        #[inline]
        #[tracing::instrument(skip_all, level = "trace")]
        async fn connect(
            &self,
            addr: &std::net::SocketAddr,
            options: &Self::ConnectOptions,
        ) -> std::io::Result<Self::Stream> {
            self.$MEMBER.connect(addr, options).await
        }
        #[inline]
        async fn listen(
            &self,
            addr: &std::net::SocketAddr,
            options: &Self::ListenOptions,
        ) -> std::io::Result<Self::Listener> {
            self.$MEMBER.listen(addr, options).await
        }
    }
    #[async_trait::async_trait]
    impl $crate::traits::NetStreamProvider<tor_general_addr::unix::SocketAddr> for $ttype {
        type Stream = <$MTY as $crate::traits::NetStreamProvider<tor_general_addr::unix::SocketAddr>>::Stream;
        type Listener = <$MTY as $crate::traits::NetStreamProvider<tor_general_addr::unix::SocketAddr>>::Listener;
        type ConnectOptions = <$MTY as $crate::traits::NetStreamProvider<tor_general_addr::unix::SocketAddr>>::ConnectOptions;
        type ListenOptions = <$MTY as $crate::traits::NetStreamProvider<tor_general_addr::unix::SocketAddr>>::ListenOptions;
        #[inline]
        #[tracing::instrument(skip_all, level = "trace")]
        async fn connect(
            &self,
            addr: &tor_general_addr::unix::SocketAddr,
            options: &Self::ConnectOptions,
        ) -> std::io::Result<Self::Stream> {
            self.$MEMBER.connect(addr, options).await
        }
        #[inline]
        async fn listen(
            &self,
            addr: &tor_general_addr::unix::SocketAddr,
            options: &Self::ListenOptions,
        ) -> std::io::Result<Self::Listener> {
            self.$MEMBER.listen(addr, options).await
        }
    }

    impl<S> $crate::traits::TlsProvider<S> for $ttype
    where S: futures::AsyncRead + futures::AsyncWrite + $crate::traits::StreamOps + Unpin + Send + 'static,
    {
        type Connector = <$MTY as $crate::traits::TlsProvider<S>>::Connector;
        type TlsStream = <$MTY as $crate::traits::TlsProvider<S>>::TlsStream;
        type Acceptor = <$MTY as $crate::traits::TlsProvider<S>>::Acceptor;
        type TlsServerStream = <$MTY as $crate::traits::TlsProvider<S>>::TlsServerStream;

        #[inline]
        fn tls_connector(&self) -> Self::Connector {
            self.$MEMBER.tls_connector()
        }
        #[inline]
        fn tls_acceptor(&self, settings: $crate::traits::TlsAcceptorSettings) -> std::io::Result<Self::Acceptor> {
           <$MTY as $crate::traits::TlsProvider<S>>::tls_acceptor(&self.$MEMBER, settings)
        }
        #[inline]
        fn supports_keying_material_export(&self) -> bool {
            <$MTY as $crate::traits::TlsProvider<S>>::supports_keying_material_export(&self.$MEMBER)
        }
    }

    #[async_trait::async_trait]
    impl $crate::traits::UdpProvider for $ttype {
        type UdpSocket = <$MTY as $crate::traits::UdpProvider>::UdpSocket;

        #[inline]
        async fn bind(&self, addr: &std::net::SocketAddr) -> std::io::Result<Self::UdpSocket> {
            self.$MEMBER.bind(addr).await
        }
    }

    impl $crate::traits::JoinSetProvider for $ttype {
        type JoinSet<T: Send + Sync + 'static> = <$MTY as $crate::traits::JoinSetProvider>::JoinSet<T>;

        fn new_join_set<T>(&self) -> Self::JoinSet<T>
        where T: Send + Sync + 'static {
            self.$MEMBER.new_join_set::<T>()
        }
    }

    impl std::fmt::Debug for $ttype {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct(stringify!($ttype)).finish_non_exhaustive()
        }
    }

    // This boilerplate will fail unless $ttype implements Runtime.
    #[allow(unused)]
    const _ : () = {
        fn assert_runtime<R: $crate::Runtime>() {}
        fn check() {
            assert_runtime::<$ttype>();
        }
    };
}
