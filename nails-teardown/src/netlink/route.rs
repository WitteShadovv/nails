// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Policy-routing rules and links, over `NETLINK_ROUTE`.
//!
//! A rule is kept as the kernel lists it ([`Rule`]): its `fib_rule_hdr` and
//! its attributes. The same bytes are what `RTM_DELRULE` takes back, so a rule
//! is deleted as exactly the one listed, whatever selectors and action it has,
//! where `ip rule del` rebuilds them from the words `ip rule show` prints. A
//! link is named by its interface index.

use super::{F_DUMP, F_REQUEST, Message, Socket, attributes};
use serde::{Deserialize, Serialize};
use std::io;

/// `RTM_NEWRULE`, the type of each rule a list sends.
const RTM_NEWRULE: u16 = 32;
/// `RTM_GETRULE`.
const RTM_GETRULE: u16 = 34;

/// `FRA_PRIORITY`: a rule's priority.
#[cfg(test)]
const FRA_PRIORITY: u16 = 6;
/// `FRA_TABLE`: a rule's table, where it does not fit the header's byte.
#[cfg(test)]
const FRA_TABLE: u16 = 15;

/// The size of `struct fib_rule_hdr`.
const RULE_HEADER_LEN: usize = 12;

/// The rule flags the kernel sets and clears by itself as other objects come
/// and go, which are not part of what the rule is: `FIB_RULE_UNRESOLVED` (a
/// goto whose target is gone), `FIB_RULE_IIF_DETACHED` and
/// `FIB_RULE_OIF_DETACHED` (an interface the rule names that is gone). `ip
/// rule show` prints them as `[unresolved]` and `[detached]`.
const TRANSIENT_FLAGS: u32 = 0x4 | 0x8 | 0x10;

/// `AF_INET`.
pub const AF_INET: u8 = 2;
/// `AF_INET6`.
pub const AF_INET6: u8 = 10;

/// One policy-routing rule, as the kernel lists it.
#[derive(Debug, Clone, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// The rule's `fib_rule_hdr`, then its attributes.
    body: Vec<u8>,
}

impl PartialEq for Rule {
    /// Two rules are the same when they list the same, but for the flags the
    /// kernel changes by itself ([`TRANSIENT_FLAGS`]).
    fn eq(&self, other: &Self) -> bool {
        self.lasting() == other.lasting()
    }
}

impl Rule {
    /// A rule from the body of a listed message; `None` when it is too short
    /// for its header or its attributes do not fill it.
    pub fn from_body(body: Vec<u8>) -> Option<Self> {
        let rule = Rule { body };
        rule.is_valid().then_some(rule)
    }

    /// Whether the body holds a whole header and attributes that fill the
    /// rest of it.
    pub fn is_valid(&self) -> bool {
        if self.body.len() < RULE_HEADER_LEN {
            return false;
        }
        let used: usize = attributes(&self.body, RULE_HEADER_LEN)
            .iter()
            .map(|(_, payload)| super::align(super::ATTR_HEADER_LEN + payload.len()))
            .sum();
        RULE_HEADER_LEN + used == self.body.len()
    }

    /// The body with the transient flags cleared.
    fn lasting(&self) -> Vec<u8> {
        let mut body = self.body.clone();
        if let Some(flags) = body.get_mut(8..12) {
            let value = u32::from_ne_bytes(flags.try_into().unwrap_or_default()) & !TRANSIENT_FLAGS;
            flags.copy_from_slice(&value.to_ne_bytes());
        }
        body
    }
}

/// The rules of `family` ([`AF_INET`], [`AF_INET6`]), in the kernel's order.
pub fn rules(family: u8) -> io::Result<Vec<Rule>> {
    let mut socket = Socket::open(None)?;
    let mut header = [0u8; RULE_HEADER_LEN];
    header[0] = family;
    let replies = socket.dump(&Message::new(RTM_GETRULE, F_REQUEST | F_DUMP, &header))?;
    replies
        .into_iter()
        .filter(|reply| reply.kind == RTM_NEWRULE)
        .map(|reply| {
            Rule::from_body(reply.body).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "a rule that does not parse")
            })
        })
        .collect()
}

#[cfg(test)]
pub(crate) fn rule_for_tests(family: u8, priority: u32, table: u32, flags: u32) -> Rule {
    let mut header = [0u8; RULE_HEADER_LEN];
    header[0] = family;
    header[7] = 1; // FR_ACT_TO_TBL
    header[8..12].copy_from_slice(&flags.to_ne_bytes());
    let message = Message::new(0, 0, &header)
        .attr_u32(FRA_PRIORITY, priority)
        .attr_u32(FRA_TABLE, table);
    Rule {
        body: message.body_for_tests().to_vec(),
    }
}
