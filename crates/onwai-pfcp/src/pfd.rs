use std::collections::BTreeMap;

use pfcp_msg::{ApplicationIdPfds, PfdContext};

/// The PFDs a UP function stores per Application Identifier (clause 6.2.5.3). They apply to every PFCP session, whichever CP function
/// provisioned them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PfdStore {
    apps: BTreeMap<Vec<u8>, Vec<PfdContext>>,
}

impl PfdStore {
    /// Apply a PFCP PFD Management Request: an empty request deletes everything provisioned earlier; otherwise the PFDs of each
    /// Application Identifier named in the request replace the ones stored for it (an Application ID's PFDs IE without PFD contexts
    /// leaves that application without PFDs). Returns the application identifiers that changed.
    pub fn apply(&mut self, request: &[ApplicationIdPfds]) -> Vec<Vec<u8>> {
        if request.is_empty() {
            let gone = self.apps.keys().cloned().collect();
            self.apps.clear();
            return gone;
        }
        let mut changed = Vec::new();
        for a in request {
            let Some(id) = &a.application_id else {
                continue;
            };
            self.apps.remove(&id.0);
            if !a.pfd_context.is_empty() {
                self.apps.insert(id.0.clone(), a.pfd_context.clone());
            }
            changed.push(id.0.clone());
        }
        changed
    }

    /// How many applications the store would hold after [`PfdStore::apply`] of this request (the store is not changed).
    pub fn would_hold(&self, request: &[ApplicationIdPfds]) -> usize {
        if request.is_empty() {
            return 0;
        }
        let mut ids: std::collections::BTreeSet<&[u8]> =
            self.apps.keys().map(Vec::as_slice).collect();
        for a in request {
            let Some(id) = &a.application_id else {
                continue;
            };
            if a.pfd_context.is_empty() {
                ids.remove(id.0.as_slice());
            } else {
                ids.insert(id.0.as_slice());
            }
        }
        ids.len()
    }

    /// The PFDs of one application.
    pub fn get(&self, application_id: &[u8]) -> Option<&[PfdContext]> {
        self.apps.get(application_id).map(Vec::as_slice)
    }

    pub fn applications(&self) -> impl Iterator<Item = &[u8]> {
        self.apps.keys().map(Vec::as_slice)
    }

    pub fn len(&self) -> usize {
        self.apps.len()
    }

    pub fn is_empty(&self) -> bool {
        self.apps.is_empty()
    }
}
