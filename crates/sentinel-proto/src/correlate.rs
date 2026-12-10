//! Request/response correlation. JSON-RPC responses do not repeat the method, so the
//! interceptor remembers it per request id, in a bounded table.

use std::collections::{HashMap, VecDeque};

use crate::event::Direction;
use crate::jsonrpc::RequestId;

/// Remembers the method of in-flight requests so their responses can be classified.
///
/// Requests can flow both ways (client → server `tools/call`, server → client
/// `sampling/createMessage`), and the two sides number their ids independently, so the key
/// includes the request's direction. The table holds at most `cap` entries; the oldest are
/// evicted first, so a peer that never answers cannot grow memory without bound.
#[derive(Debug)]
pub struct Correlator {
    pending: HashMap<(Direction, RequestId), String>,
    order: VecDeque<(Direction, RequestId)>,
    cap: usize,
}

impl Correlator {
    pub fn new(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            pending: HashMap::new(),
            order: VecDeque::new(),
            cap,
        }
    }

    /// Record a request travelling in `direction`.
    pub fn observe_request(&mut self, direction: Direction, id: RequestId, method: &str) {
        let key = (direction, id);
        if self
            .pending
            .insert(key.clone(), method.to_owned())
            .is_none()
        {
            self.order.push_back(key);
        }
        while self.order.len() > self.cap {
            if let Some(old) = self.order.pop_front() {
                self.pending.remove(&old);
            }
        }
    }

    /// Resolve a response (or error) travelling in `response_direction`. The request it
    /// answers travelled the opposite way. Returns the request's method and forgets it.
    pub fn resolve_response(
        &mut self,
        response_direction: Direction,
        id: &RequestId,
    ) -> Option<String> {
        let key = (response_direction.opposite(), id.clone());
        let method = self.pending.remove(&key)?;
        self.order.retain(|k| k != &key);
        Some(method)
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}

impl Default for Correlator {
    fn default() -> Self {
        Self::new(4096)
    }
}
