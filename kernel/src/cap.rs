#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Rights(u8);

impl Rights {
    pub const WRITE: Self = Self(1);
    pub const SEND: Self = Self(2);
    pub const RECV: Self = Self(4);
    pub const GRANT: Self = Self(8);
    pub const IN: Self = Self(16);
    pub const OUT: Self = Self(32);
    pub const MAP: Self = Self(64);
    pub const CONTROL: Self = Self(128);

    pub const fn from_bits(bits: u64) -> Option<Self> {
        if bits > u8::MAX as u64 { None } else { Some(Self(bits as u8)) }
    }

    pub const fn bits(self) -> u8 { self.0 }
    pub const fn empty() -> Self { Self(0) }
    pub const fn contains(self, other: Self) -> bool { self.0 & other.0 == other.0 }
    pub const fn is_subset_of(self, other: Self) -> bool { other.contains(self) }
}

impl core::ops::BitOr for Rights {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self { Self(self.0 | rhs.0) }
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FramebufferInfo {
    pub width: u64,
    pub height: u64,
    pub stride: u64,
    pub bpp: u64,
    pub format: u64,
    pub byte_len: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Object {
    Console,
    Endpoint(usize),
    IoPort { base: u16, len: u16 },
    Irq(u8),
    Framebuffer,
    Dma { max_pages: u16 },
    Memory { max_pages: u32 },
    SharedMem(usize),
    Process(usize),
    /// Read-only view of all processes and their capabilities (Settings app).
    SystemInfo,
    /// Read-only access to the kernel security event log (guardian).
    SecurityEvents,
}

#[derive(Clone, Copy)]
pub struct Capability {
    pub object: Object,
    pub rights: Rights,
    pub badge: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    Console,
    Endpoint,
    IoPort,
    Irq,
    Framebuffer,
    Dma,
    Memory,
    SharedMem,
    Process,
    SystemInfo,
    SecurityEvents,
}

#[derive(Clone, Copy)]
pub enum CapError {
    BadHandle,
    Denied,
    Full,
    Empty,
    Fault,
    TooBig,
}

impl CapError {
    pub const fn code(self) -> u64 {
        (match self {
            Self::Denied => -1,
            Self::BadHandle => -9,
            Self::Full => -24,
            Self::Empty => -11,
            Self::Fault => -14,
            Self::TooBig => -7,
        }) as u64
    }

    pub const fn reason(self) -> &'static str {
        match self {
            Self::BadHandle => "bad handle",
            Self::Denied => "permission denied",
            Self::Full => "full",
            Self::Empty => "empty",
            Self::Fault => "bad pointer",
            Self::TooBig => "too large",
        }
    }
}

pub struct CapTable {
    slots: [Option<Capability>; 16],
}

impl CapTable {
    pub const fn new() -> Self { Self { slots: [None; 16] } }

    pub fn insert(&mut self, value: Capability) -> Option<u32> {
        let index = self.slots.iter().position(Option::is_none)?;
        self.slots[index] = Some(value);
        Some(index as u32)
    }

    pub fn get(&self, handle: u32) -> Result<Capability, CapError> {
        self.slots.get(handle as usize).copied().flatten().ok_or(CapError::BadHandle)
    }

    pub fn remove(&mut self, handle: u32) -> Result<Capability, CapError> {
        self.slots.get_mut(handle as usize).and_then(Option::take).ok_or(CapError::BadHandle)
    }
}

pub fn check(table: &CapTable, handle: u32, kind: ObjectKind, rights: Rights)
    -> Result<Capability, CapError>
{
    let valid = matches!((kind, table.get(handle)?.object),
        (ObjectKind::Console, Object::Console)
        | (ObjectKind::Endpoint, Object::Endpoint(_))
        | (ObjectKind::IoPort, Object::IoPort { .. })
        | (ObjectKind::Irq, Object::Irq(_))
        | (ObjectKind::Framebuffer, Object::Framebuffer)
        | (ObjectKind::Dma, Object::Dma { .. })
        | (ObjectKind::Memory, Object::Memory { .. })
        | (ObjectKind::SharedMem, Object::SharedMem(_))
        | (ObjectKind::Process, Object::Process(_))
        | (ObjectKind::SystemInfo, Object::SystemInfo)
        | (ObjectKind::SecurityEvents, Object::SecurityEvents)
    );
    let cap = table.get(handle)?;
    if !valid || !cap.rights.contains(rights) { Err(CapError::Denied) } else { Ok(cap) }
}

pub const fn handle(raw: u64) -> u32 {
    if raw > u32::MAX as u64 { u32::MAX } else { raw as u32 }
}
