//! Authoritative portable items. Each id occupies one space. The owner may
//! grant one destination at the current revision and may revoke it. Transfer
//! moves the item only when that grant matches, the revision matches, and the
//! item is not held. A repeated request id returns the original receipt.
//! Snapshots are the serde record; restore enforces the same bounds.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub items: usize,
    pub per_space: usize,
    pub requests: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    Missing,
    Forbidden,
    Conflict,
    Duplicate,
    Held,
    Full,
    Invalid,
    Exhausted,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Item<T> {
    pub owner: u64,
    pub space: u64,
    pub revision: u64,
    pub held: bool,
    pub value: T,
}

/// Owner consent for one destination at one item revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub destination: u64,
    pub revision: u64,
}

/// Outcome of one accepted request. Replay returns this value unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub item: u64,
    pub source: u64,
    pub destination: u64,
    pub revision: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot<T> {
    pub items: BTreeMap<u64, Item<T>>,
    pub grants: BTreeMap<u64, Grant>,
    pub requests: BTreeMap<u128, Receipt>,
}

pub struct Registry<T> {
    limits: Limits,
    items: BTreeMap<u64, Item<T>>,
    grants: BTreeMap<u64, Grant>,
    requests: BTreeMap<u128, Receipt>,
}

fn limits_ok(limits: Limits) -> Result<(), Reject> {
    if limits.items == 0 || limits.per_space == 0 || limits.requests == 0 {
        Err(Reject::Invalid)
    } else {
        Ok(())
    }
}

impl<T> Registry<T> {
    pub fn new(limits: Limits) -> Result<Self, Reject> {
        Self::restore(
            limits,
            Snapshot {
                items: BTreeMap::new(),
                grants: BTreeMap::new(),
                requests: BTreeMap::new(),
            },
        )
    }

    pub fn restore(limits: Limits, snap: Snapshot<T>) -> Result<Self, Reject> {
        limits_ok(limits)?;
        if snap.items.len() > limits.items || snap.requests.len() > limits.requests {
            return Err(Reject::Full);
        }
        let mut spaces: BTreeMap<u64, usize> = BTreeMap::new();
        for item in snap.items.values() {
            if item.revision == 0 {
                return Err(Reject::Invalid);
            }
            let n = spaces.entry(item.space).or_default();
            *n += 1;
            if *n > limits.per_space {
                return Err(Reject::Full);
            }
        }
        for (id, grant) in &snap.grants {
            let Some(item) = snap.items.get(id) else {
                return Err(Reject::Invalid);
            };
            if item.held || grant.revision != item.revision || grant.destination == item.space {
                return Err(Reject::Invalid);
            }
        }
        let mut seen: BTreeMap<(u64, u64), u64> = BTreeMap::new();
        for receipt in snap.requests.values() {
            let Some(item) = snap.items.get(&receipt.item) else {
                return Err(Reject::Invalid);
            };
            if receipt.revision == 0
                || receipt.revision > item.revision
                || receipt.source == receipt.destination
            {
                return Err(Reject::Invalid);
            }
            if receipt.revision == item.revision && receipt.destination != item.space {
                return Err(Reject::Invalid);
            }
            if let Some(dest) = seen.insert((receipt.item, receipt.revision), receipt.destination) {
                if dest != receipt.destination {
                    return Err(Reject::Invalid);
                }
            }
        }
        Ok(Self {
            limits,
            items: snap.items,
            grants: snap.grants,
            requests: snap.requests,
        })
    }

    pub fn get(&self, item: u64) -> Option<&Item<T>> {
        self.items.get(&item)
    }

    pub fn count(&self, space: u64) -> usize {
        self.items
            .values()
            .filter(|item| item.space == space)
            .count()
    }

    pub fn snapshot(&self) -> Snapshot<T>
    where
        T: Clone,
    {
        Snapshot {
            items: self.items.clone(),
            grants: self.grants.clone(),
            requests: self.requests.clone(),
        }
    }

    /// First revision is 1. The id is unique across every space.
    pub fn insert(&mut self, item: u64, owner: u64, space: u64, value: T) -> Result<(), Reject> {
        if self.items.contains_key(&item) {
            return Err(Reject::Duplicate);
        }
        if self.items.len() >= self.limits.items || self.count(space) >= self.limits.per_space {
            return Err(Reject::Full);
        }
        self.items.insert(
            item,
            Item {
                owner,
                space,
                revision: 1,
                held: false,
                value,
            },
        );
        Ok(())
    }

    fn owner_rev(&self, owner: u64, item: u64, expected: u64) -> Result<(), Reject> {
        let Some(row) = self.items.get(&item) else {
            return Err(Reject::Missing);
        };
        if row.owner != owner {
            return Err(Reject::Forbidden);
        }
        if row.revision != expected {
            return Err(Reject::Conflict);
        }
        Ok(())
    }

    /// Checked replacement. Bumps the revision and drops any grant.
    pub fn revise(
        &mut self,
        owner: u64,
        item: u64,
        expected: u64,
        value: T,
    ) -> Result<u64, Reject> {
        self.owner_rev(owner, item, expected)?;
        let revision = expected.checked_add(1).ok_or(Reject::Exhausted)?;
        {
            let Some(row) = self.items.get_mut(&item) else {
                return Err(Reject::Missing);
            };
            if row.held {
                return Err(Reject::Held);
            }
            row.revision = revision;
            row.value = value;
        }
        self.grants.remove(&item);
        Ok(revision)
    }

    /// Held items stay in place. Holding drops a live grant; release does not.
    pub fn hold(&mut self, owner: u64, item: u64, expected: u64, held: bool) -> Result<(), Reject> {
        self.owner_rev(owner, item, expected)?;
        {
            let Some(row) = self.items.get_mut(&item) else {
                return Err(Reject::Missing);
            };
            row.held = held;
        }
        if held {
            self.grants.remove(&item);
        }
        Ok(())
    }

    pub fn grant(
        &mut self,
        owner: u64,
        item: u64,
        expected: u64,
        destination: u64,
    ) -> Result<(), Reject> {
        self.owner_rev(owner, item, expected)?;
        let (held, space) = {
            let Some(row) = self.items.get(&item) else {
                return Err(Reject::Missing);
            };
            (row.held, row.space)
        };
        if held {
            return Err(Reject::Held);
        }
        if destination == space {
            return Err(Reject::Invalid);
        }
        self.grants.insert(
            item,
            Grant {
                destination,
                revision: expected,
            },
        );
        Ok(())
    }

    pub fn revoke(&mut self, owner: u64, item: u64, expected: u64) -> Result<(), Reject> {
        self.owner_rev(owner, item, expected)?;
        self.grants.remove(&item);
        Ok(())
    }

    /// Atomic move. Same request id and arguments replay the stored receipt.
    /// Retire a request only after the caller has finished retrying it.
    pub fn transfer(
        &mut self,
        request: u128,
        item: u64,
        expected: u64,
        destination: u64,
    ) -> Result<Receipt, Reject> {
        if let Some(done) = self.requests.get(&request).copied() {
            let replay = expected.checked_add(1).is_some_and(|revision| {
                done.item == item && done.destination == destination && done.revision == revision
            });
            return if replay {
                Ok(done)
            } else {
                Err(Reject::Conflict)
            };
        }
        if self.requests.len() >= self.limits.requests {
            return Err(Reject::Full);
        }
        let (revision_now, held, source) = {
            let Some(row) = self.items.get(&item) else {
                return Err(Reject::Missing);
            };
            (row.revision, row.held, row.space)
        };
        if revision_now != expected {
            return Err(Reject::Conflict);
        }
        if held {
            return Err(Reject::Held);
        }
        if destination == source {
            return Err(Reject::Invalid);
        }
        let Some(grant) = self.grants.get(&item).copied() else {
            return Err(Reject::Forbidden);
        };
        if grant.destination != destination || grant.revision != expected {
            return Err(Reject::Forbidden);
        }
        if self.count(destination) >= self.limits.per_space {
            return Err(Reject::Full);
        }
        let revision = expected.checked_add(1).ok_or(Reject::Exhausted)?;
        {
            let Some(row) = self.items.get_mut(&item) else {
                return Err(Reject::Missing);
            };
            row.space = destination;
            row.revision = revision;
        }
        self.grants.remove(&item);
        let receipt = Receipt {
            item,
            source,
            destination,
            revision,
        };
        self.requests.insert(request, receipt);
        Ok(receipt)
    }

    pub fn retire(&mut self, request: u128) -> bool {
        self.requests.remove(&request).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Limits {
        Limits {
            items: 3,
            per_space: 2,
            requests: 2,
        }
    }

    #[test]
    fn transfer_is_atomic_idempotent_and_checks_grant_revision_hold_and_bounds() {
        let mut registry = Registry::new(limits()).unwrap();
        assert!(Registry::<u8>::new(Limits {
            items: 0,
            per_space: 1,
            requests: 1
        })
        .is_err());
        registry.insert(1, 10, 1, 7u8).unwrap();
        assert_eq!(registry.insert(1, 10, 2, 8), Err(Reject::Duplicate));
        registry.insert(2, 10, 1, 1).unwrap();
        assert_eq!(registry.insert(3, 10, 1, 1), Err(Reject::Full));
        registry.insert(3, 11, 2, 1).unwrap();
        assert_eq!(registry.insert(4, 11, 3, 1), Err(Reject::Full));

        assert_eq!(registry.grant(11, 1, 1, 2), Err(Reject::Forbidden));
        assert_eq!(registry.grant(10, 1, 0, 2), Err(Reject::Conflict));
        assert_eq!(registry.grant(10, 1, 1, 1), Err(Reject::Invalid));
        registry.grant(10, 1, 1, 2).unwrap();
        registry.grant(10, 1, 1, 3).unwrap();
        assert_eq!(registry.transfer(9, 1, 1, 2), Err(Reject::Forbidden));
        registry.revoke(10, 1, 1).unwrap();
        assert_eq!(registry.transfer(9, 1, 1, 3), Err(Reject::Forbidden));
        assert_eq!(registry.get(1).unwrap().space, 1);

        registry.grant(10, 1, 1, 3).unwrap();
        registry.hold(10, 1, 1, true).unwrap();
        assert!(registry.snapshot().grants.get(&1).is_none());
        assert_eq!(registry.transfer(9, 1, 1, 3), Err(Reject::Held));
        assert_eq!(registry.revise(10, 1, 1, 9), Err(Reject::Held));
        assert_eq!(
            registry
                .get(1)
                .map(|item| (item.space, item.revision, item.value)),
            Some((1, 1, 7))
        );
        registry.hold(10, 1, 1, false).unwrap();
        registry.grant(10, 1, 1, 3).unwrap();

        let receipt = registry.transfer(9, 1, 1, 3).unwrap();
        assert_eq!(
            receipt,
            Receipt {
                item: 1,
                source: 1,
                destination: 3,
                revision: 2
            }
        );
        assert_eq!(registry.count(1), 1);
        assert_eq!(registry.count(3), 1);
        assert_eq!(registry.transfer(9, 1, 1, 3).unwrap(), receipt);
        assert_eq!(registry.get(1).unwrap().revision, 2);
        assert_eq!(registry.transfer(9, 1, 1, 4), Err(Reject::Conflict));
        assert_eq!(registry.get(1).unwrap().space, 3);

        assert_eq!(registry.revise(11, 1, 2, 9), Err(Reject::Forbidden));
        assert_eq!(registry.revise(10, 1, 2, 9).unwrap(), 3);
        assert!(registry.snapshot().grants.is_empty());
        registry.grant(10, 1, 3, 1).unwrap();
        assert_eq!(registry.transfer(8, 1, 2, 1), Err(Reject::Conflict));
        let moved = registry.transfer(8, 1, 3, 1).unwrap();
        assert_eq!(moved.revision, 4);
        assert_eq!(registry.count(1), 2);
        assert_eq!(registry.count(3), 0);
        assert_eq!(registry.transfer(9, 1, 3, 1), Err(Reject::Conflict));
        assert_eq!(registry.get(1).unwrap().revision, 4);

        registry.grant(11, 3, 1, 1).unwrap();
        assert_eq!(registry.transfer(7, 3, 1, 1), Err(Reject::Full));
        assert_eq!(registry.get(3).unwrap().space, 2);
        assert!(registry.retire(8));
        assert_eq!(registry.transfer(7, 3, 1, 1), Err(Reject::Full));
        assert!(!registry.snapshot().requests.contains_key(&7));
        registry.grant(11, 3, 1, 3).unwrap();
        registry.transfer(7, 3, 1, 3).unwrap();
        assert_eq!(registry.count(3), 1);
        assert_eq!(registry.count(2), 0);
        assert_eq!(
            registry.count(1) + registry.count(2) + registry.count(3),
            registry.snapshot().items.len()
        );

        let snap = registry.snapshot();
        let restored: Snapshot<u8> =
            serde_json::from_slice(&serde_json::to_vec(&snap).unwrap()).unwrap();
        let mut restored = Registry::restore(limits(), restored).unwrap();
        assert_eq!(restored.snapshot(), snap);
        assert_eq!(restored.transfer(9, 1, 1, 3).unwrap(), receipt);
        assert_eq!(restored.get(1).unwrap().space, 1);
        assert!(restored.retire(9));
        assert_eq!(restored.transfer(9, 1, 1, 3), Err(Reject::Conflict));
    }

    #[test]
    fn snapshot_rejects_inconsistent_records_and_revision_overflow() {
        assert!(serde_json::from_str::<Snapshot<u8>>(
            r#"{"items":{},"grants":{},"requests":{},"extra":1}"#
        )
        .is_err());

        let limits = Limits {
            items: 2,
            per_space: 2,
            requests: 2,
        };
        let mut items = BTreeMap::from([(
            1,
            Item {
                owner: 1,
                space: 1,
                revision: 2,
                held: false,
                value: 1u8,
            },
        )]);
        let good = Snapshot {
            items: items.clone(),
            grants: BTreeMap::from([(
                1,
                Grant {
                    destination: 2,
                    revision: 2,
                },
            )]),
            requests: BTreeMap::from([(
                4,
                Receipt {
                    item: 1,
                    source: 2,
                    destination: 1,
                    revision: 2,
                },
            )]),
        };
        Registry::<u8>::restore(limits, good).unwrap();

        let broken = [
            Snapshot {
                grants: BTreeMap::from([(
                    9,
                    Grant {
                        destination: 2,
                        revision: 2,
                    },
                )]),
                ..items_snap(items.clone())
            },
            Snapshot {
                grants: BTreeMap::from([(
                    1,
                    Grant {
                        destination: 2,
                        revision: 1,
                    },
                )]),
                ..items_snap(items.clone())
            },
            Snapshot {
                grants: BTreeMap::from([(
                    1,
                    Grant {
                        destination: 1,
                        revision: 2,
                    },
                )]),
                ..items_snap(items.clone())
            },
        ];
        for snap in broken {
            assert_eq!(
                Registry::<u8>::restore(limits, snap).err(),
                Some(Reject::Invalid)
            );
        }

        items.get_mut(&1).unwrap().held = true;
        assert_eq!(
            Registry::<u8>::restore(
                limits,
                Snapshot {
                    grants: BTreeMap::from([(
                        1,
                        Grant {
                            destination: 2,
                            revision: 2,
                        },
                    )]),
                    ..items_snap(items.clone())
                },
            )
            .err(),
            Some(Reject::Invalid)
        );
        items.get_mut(&1).unwrap().held = false;
        items.get_mut(&1).unwrap().revision = 0;
        assert_eq!(
            Registry::<u8>::restore(limits, items_snap(items.clone())).err(),
            Some(Reject::Invalid)
        );

        items.get_mut(&1).unwrap().revision = 2;
        let ahead = Receipt {
            item: 1,
            source: 1,
            destination: 2,
            revision: 3,
        };
        assert_eq!(
            Registry::<u8>::restore(
                limits,
                Snapshot {
                    requests: BTreeMap::from([(1, ahead)]),
                    ..items_snap(items.clone())
                },
            )
            .err(),
            Some(Reject::Invalid)
        );
        assert_eq!(
            Registry::<u8>::restore(
                Limits {
                    items: 1,
                    per_space: 1,
                    requests: 1,
                },
                Snapshot {
                    items: BTreeMap::from([
                        (
                            1,
                            Item {
                                owner: 1,
                                space: 1,
                                revision: 1,
                                held: false,
                                value: 1
                            }
                        ),
                        (
                            2,
                            Item {
                                owner: 1,
                                space: 2,
                                revision: 1,
                                held: false,
                                value: 1
                            }
                        ),
                    ]),
                    grants: BTreeMap::new(),
                    requests: BTreeMap::new(),
                },
            )
            .err(),
            Some(Reject::Full)
        );

        let mut capped = Registry::restore(
            Limits {
                items: 1,
                per_space: 1,
                requests: 1,
            },
            Snapshot {
                items: BTreeMap::from([(
                    1,
                    Item {
                        owner: 1,
                        space: 1,
                        revision: u64::MAX,
                        held: false,
                        value: 1,
                    },
                )]),
                grants: BTreeMap::from([(
                    1,
                    Grant {
                        destination: 2,
                        revision: u64::MAX,
                    },
                )]),
                requests: BTreeMap::new(),
            },
        )
        .unwrap();
        assert_eq!(capped.transfer(1, 1, u64::MAX, 2), Err(Reject::Exhausted));
        assert_eq!(capped.get(1).unwrap().space, 1);
        assert_eq!(capped.get(1).unwrap().revision, u64::MAX);
        assert!(capped.snapshot().requests.is_empty());
    }

    fn items_snap(items: BTreeMap<u64, Item<u8>>) -> Snapshot<u8> {
        Snapshot {
            items,
            grants: BTreeMap::new(),
            requests: BTreeMap::new(),
        }
    }
}
