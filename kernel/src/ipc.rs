use alloc::{collections::VecDeque, vec::Vec};
use spin::Mutex;

use crate::cap::{CapError, Capability};

const QUEUE_CAPACITY: usize = 32;
pub const MAX_MESSAGE: usize = 600;

pub struct Message {
    pub data: [u8; MAX_MESSAGE],
    pub len: usize,
    pub cap: Option<Capability>,
    pub badge: u64,
}

pub struct Endpoint {
    queue: VecDeque<Message>,
}

static ENDPOINTS: Mutex<Vec<Endpoint>> = Mutex::new(Vec::new());

pub fn create_endpoint() -> usize {
    let mut endpoints = ENDPOINTS.lock();
    let id = endpoints.len();
    endpoints.push(Endpoint { queue: VecDeque::new() });
    id
}

pub fn send(
    endpoint: usize,
    data: &[u8],
    cap: Option<Capability>,
    badge: u64,
) -> Result<(), CapError> {
    if data.len() > MAX_MESSAGE {
        return Err(CapError::TooBig);
    }
    let mut endpoints = ENDPOINTS.lock();
    let endpoint = endpoints.get_mut(endpoint).ok_or(CapError::BadHandle)?;
    if endpoint.queue.len() >= QUEUE_CAPACITY {
        return Err(CapError::Full);
    }
    let mut message = Message {
        data: [0; MAX_MESSAGE],
        len: data.len(),
        cap,
        badge,
    };
    message.data[..data.len()].copy_from_slice(data);
    endpoint.queue.push_back(message);
    Ok(())
}

pub fn recv(endpoint: usize) -> Result<Message, CapError> {
    ENDPOINTS
        .lock()
        .get_mut(endpoint)
        .ok_or(CapError::BadHandle)?
        .queue
        .pop_front()
        .ok_or(CapError::Empty)
}
