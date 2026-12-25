use core::fmt;
use heapless::Vec;
use managed::ManagedSlice;

use super::socket_meta::Meta;
use crate::config::IFACE_MAX_ADDR_COUNT;
use crate::socket::{AnySocket, PollAt, Socket};
use crate::wire::IpCidr;

/// Opaque struct with space for storing one socket.
///
/// This is public so you can use it to allocate space for storing
/// sockets when creating an Interface.
#[derive(Debug, Default)]
pub struct SocketStorage<'a> {
    inner: Option<Item<'a>>,
}

impl<'a> SocketStorage<'a> {
    pub const EMPTY: Self = Self { inner: None };
}

/// An item of a socket set.
#[derive(Debug)]
pub(crate) struct Item<'a> {
    pub(crate) meta: Meta,
    pub(crate) socket: Socket<'a>,
    /// Until then, the socket has nothing to send. Every mutable access from outside of
    /// `Interface::socket_egress` sets it to `Now`.
    pub(crate) poll_at: PollAt,
}

impl<'a> Item<'a> {
    fn socket_mut(&mut self) -> &mut Socket<'a> {
        self.poll_at = PollAt::Now;
        &mut self.socket
    }
}

/// A handle, identifying a socket in an Interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SocketHandle(usize);

impl fmt::Display for SocketHandle {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

/// An extensible set of sockets.
///
/// The lifetime `'a` is used when storing a `Socket<'a>`.  If you're using
/// owned buffers for your sockets (passed in as `Vec`s) you can use
/// `SocketSet<'static>`.
#[derive(Debug)]
pub struct SocketSet<'a> {
    sockets: ManagedSlice<'a, SocketStorage<'a>>,
    /// The addresses of the interface when the sockets were last polled.
    pub(crate) ip_addrs: Vec<IpCidr, IFACE_MAX_ADDR_COUNT>,
    pub(crate) any_ip: bool,
    /// The slot of the last socket that accepted a packet, by packet hash. A wrong entry costs
    /// a scan.
    hints: [u16; HINTS],
}

const HINTS: usize = if cfg!(all(feature = "std", feature = "socket-tcp")) {
    1024
} else {
    1
};

impl<'a> SocketSet<'a> {
    /// Create a socket set using the provided storage.
    pub fn new<SocketsT>(sockets: SocketsT) -> SocketSet<'a>
    where
        SocketsT: Into<ManagedSlice<'a, SocketStorage<'a>>>,
    {
        let sockets = sockets.into();
        SocketSet {
            sockets,
            ip_addrs: Vec::new(),
            any_ip: false,
            hints: [0; HINTS],
        }
    }

    /// Add a socket to the set, and return its handle.
    ///
    /// # Panics
    /// This function panics if the storage is fixed-size (not a `Vec`) and is full.
    pub fn add<T: AnySocket<'a>>(&mut self, socket: T) -> SocketHandle {
        fn put<'a>(index: usize, slot: &mut SocketStorage<'a>, socket: Socket<'a>) -> SocketHandle {
            net_trace!("[{}]: adding", index);
            let handle = SocketHandle(index);
            let mut meta = Meta::default();
            meta.handle = handle;
            *slot = SocketStorage {
                inner: Some(Item {
                    meta,
                    socket,
                    poll_at: PollAt::Now,
                }),
            };
            handle
        }

        let socket = socket.upcast();

        for (index, slot) in self.sockets.iter_mut().enumerate() {
            if slot.inner.is_none() {
                return put(index, slot, socket);
            }
        }

        match &mut self.sockets {
            ManagedSlice::Borrowed(_) => panic!("adding a socket to a full SocketSet"),
            #[cfg(feature = "alloc")]
            ManagedSlice::Owned(sockets) => {
                sockets.push(SocketStorage { inner: None });
                let index = sockets.len() - 1;
                put(index, &mut sockets[index], socket)
            }
        }
    }

    /// Get a socket from the set by its handle, as mutable.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set
    /// or the socket has the wrong type.
    pub fn get<T: AnySocket<'a>>(&self, handle: SocketHandle) -> &T {
        match self.sockets[handle.0].inner.as_ref() {
            Some(item) => {
                T::downcast(&item.socket).expect("handle refers to a socket of a wrong type")
            }
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Get a mutable socket from the set by its handle, as mutable.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set
    /// or the socket has the wrong type.
    pub fn get_mut<T: AnySocket<'a>>(&mut self, handle: SocketHandle) -> &mut T {
        match self.sockets[handle.0].inner.as_mut() {
            Some(item) => T::downcast_mut(item.socket_mut())
                .expect("handle refers to a socket of a wrong type"),
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Remove a socket from the set, without changing its state.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set.
    pub fn remove(&mut self, handle: SocketHandle) -> Socket<'a> {
        net_trace!("[{}]: removing", handle.0);
        match self.sockets[handle.0].inner.take() {
            Some(item) => item.socket,
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Get an iterator to the inner sockets.
    pub fn iter(&self) -> impl Iterator<Item = (SocketHandle, &Socket<'a>)> {
        self.items().map(|i| (i.meta.handle, &i.socket))
    }

    /// Get a mutable iterator to the inner sockets.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (SocketHandle, &mut Socket<'a>)> {
        self.items_mut().map(|i| (i.meta.handle, i.socket_mut()))
    }

    /// Iterate every socket of one type in this set.
    #[allow(unused)] // unused depending on which sockets are enabled
    pub(crate) fn iter_type_mut<'s, T: AnySocket<'a> + 's>(
        &'s mut self,
    ) -> impl Iterator<Item = &'s mut T> {
        self.items_mut()
            .filter(|i| T::downcast(&i.socket).is_some())
            .filter_map(|i| T::downcast_mut(i.socket_mut()))
    }

    /// Find the first socket of one type that accepts a packet.
    ///
    /// If at most one socket can accept the packet, a `hash` of its ports makes this faster.
    #[allow(unused)] // unused depending on which sockets are enabled
    pub(crate) fn find_mut<T: AnySocket<'a>>(
        &mut self,
        hash: Option<u16>,
        use_hint: bool,
        mut accepts: impl FnMut(&T) -> bool,
    ) -> Option<&mut T> {
        let mut accepts = |slot: &SocketStorage<'a>| {
            let item = slot.inner.as_ref();
            item.and_then(|item| T::downcast(&item.socket))
                .is_some_and(&mut accepts)
        };
        let hint = hash.map(|hash| &mut self.hints[hash as usize % HINTS]);
        let index = match &hint {
            Some(hint)
                if use_hint && self.sockets.get(**hint as usize).is_some_and(&mut accepts) =>
            {
                **hint as usize
            }
            _ => self.sockets.iter().position(accepts)?,
        };
        if let Some(hint) = hint {
            *hint = index as u16;
        }
        T::downcast_mut(self.sockets[index].inner.as_mut()?.socket_mut())
    }

    /// Iterate every socket in this set.
    pub(crate) fn items(&self) -> impl Iterator<Item = &Item<'a>> + '_ {
        self.sockets.iter().filter_map(|x| x.inner.as_ref())
    }

    /// Iterate every socket in this set.
    pub(crate) fn items_mut(&mut self) -> impl Iterator<Item = &mut Item<'a>> + '_ {
        self.sockets.iter_mut().filter_map(|x| x.inner.as_mut())
    }
}
