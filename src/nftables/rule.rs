// Copyright Pit Kleyersburg <pitkley@googlemail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified or distributed
// except according to those terms.

use crate::{
    errors::*,
    nftables::{DFW_MARK, types::NftablesPacketMark, validate_packet_mark},
    types::RuleVerdict,
};
use anyhow::bail;
use derive_builder::Builder;
use std::fmt;

#[derive(Debug, Clone, Copy)]
pub(crate) enum Interface<'a> {
    /// A validated, concrete device name from Docker or a packet-mark rule.
    Name(&'a str),
    /// A configured nftables selector, possibly already quoted or containing a wildcard.
    Expression(&'a str),
}

impl fmt::Display for Interface<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => write!(f, r#""{name}""#),
            Self::Expression(expression) => f.write_str(expression),
        }
    }
}

#[derive(Debug, Clone, Builder)]
#[builder(derive(Debug), pattern = "mutable", build_fn(skip))]
#[allow(dead_code)]
pub(crate) struct Rule<'a> {
    pub in_interface: Interface<'a>,
    pub out_interface: Interface<'a>,
    #[builder(setter(into))]
    pub source_address: String,
    #[builder(setter(into))]
    pub destination_address: String,
    #[builder(setter(into))]
    pub source_address_v6: String,
    #[builder(setter(into))]
    pub destination_address_v6: String,
    #[builder(setter(into))]
    pub protocol: String,
    #[builder(setter(into))]
    pub source_port: String,
    #[builder(setter(into))]
    pub destination_port: String,
    #[builder(setter(into))]
    pub matches: String,
    #[builder(setter(into))]
    pub comment: String,
    #[builder(setter(into))]
    pub verdict: RuleVerdict,
    pub packet_mark: NftablesPacketMark,
    #[builder(setter(into))]
    pub dnat: String,
}

impl RuleBuilder<'_> {
    pub(crate) fn build(&self) -> Result<String> {
        let mut args: Vec<String> = Vec::new();

        // Handle protocol matches
        if self.source_port.is_some() || self.destination_port.is_some() {
            args.push(self.protocol.clone().unwrap_or_else(|| "tcp".to_owned()));
            if let Some(source_port) = &self.source_port {
                args.push("sport".to_owned());
                args.push(source_port.to_owned());
            }
            if let Some(destination_port) = &self.destination_port {
                args.push("dport".to_owned());
                args.push(destination_port.to_owned());
            }
        }

        // Handle `ip` matches
        if let Some(source_address) = &self.source_address {
            args.push("ip".to_owned());
            args.push("saddr".to_owned());
            args.push(source_address.to_owned());
        }
        if let Some(destination_address) = &self.destination_address {
            args.push("ip".to_owned());
            args.push("daddr".to_owned());
            args.push(destination_address.to_owned());
        }

        // Handle `ip6` matches
        if let Some(source_address) = &self.source_address_v6 {
            args.push("ip6".to_owned());
            args.push("saddr".to_owned());
            args.push(source_address.to_owned());
        }
        if let Some(destination_address) = &self.destination_address_v6 {
            args.push("ip6".to_owned());
            args.push("daddr".to_owned());
            args.push(destination_address.to_owned());
        }

        // Handle interface-matches
        if self.in_interface.is_some() || self.out_interface.is_some() {
            args.push("meta".to_owned());
            if let Some(in_interface) = &self.in_interface {
                args.push("iifname".to_owned());
                args.push(in_interface.to_string());
            }
            if let Some(out_interface) = &self.out_interface {
                args.push("oifname".to_owned());
                args.push(out_interface.to_string());
            }
        }

        // Bail if none of the above was initialized
        if args.is_empty() {
            bail!(
                "one of `{{source,destination}}_{{port,address{{,_v6}}}}`, `{{in,out}}_interface` must be initialized"
            );
        }

        if let Some(matches) = &self.matches {
            args.push(matches.to_owned());
        }

        // Mark only packets that satisfy every match.
        args.push(format!("meta mark set {DFW_MARK:#x}"));
        if let Some(mark) = self.packet_mark {
            validate_packet_mark(mark)?;
            args.push(format!(
                "meta mark set mark and {:#x} or {:#x}",
                mark.preserve_mask, mark.set_bits
            ));
        }

        if let Some(verdict) = &self.verdict {
            args.push(verdict.to_string());
        } else if let Some(dnat) = &self.dnat {
            args.push("dnat".to_owned());
            args.push(dnat.to_owned());
        }

        if let Some(comment) = &self.comment {
            args.push(format!(r#"comment "{}""#, comment));
        }

        Ok(args.join(" "))
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn builder_should_fail() {
        let rule = RuleBuilder::default();
        assert!(rule.build().is_err());
    }

    #[test]
    fn builder_should_succeed() {
        let mut rule = RuleBuilder::default();
        rule.source_port("1");
        assert!(rule.build().is_ok());
    }

    #[test]
    fn interface_names_are_quoted_and_expressions_are_preserved() {
        let rule = RuleBuilder::default()
            .in_interface(Interface::Name("meta"))
            .out_interface(Interface::Expression(r#""eth*""#))
            .verdict(RuleVerdict::Drop)
            .build()
            .unwrap();
        assert_eq!(
            rule,
            r#"meta iifname "meta" oifname "eth*" meta mark set 0xdf drop"#
        );
    }

    #[test]
    fn additional_matches_precede_the_packet_mark() {
        let rule = RuleBuilder::default()
            .in_interface(Interface::Name("docker0"))
            .matches("tcp dport 443")
            .verdict(RuleVerdict::Accept)
            .build()
            .unwrap();
        assert_eq!(
            rule,
            "meta iifname \"docker0\" tcp dport 443 meta mark set 0xdf accept"
        );
    }

    #[test]
    fn packet_mark_action_follows_matches_and_preserves_dfw_mark() {
        let rule = RuleBuilder::default()
            .in_interface(Interface::Name("br-source"))
            .out_interface(Interface::Name("tailscale0"))
            .matches("tcp dport 443")
            .packet_mark(NftablesPacketMark {
                preserve_mask: 0xff00ffff,
                set_bits: 0x40000,
            })
            .verdict(RuleVerdict::Accept)
            .build()
            .unwrap();
        assert_eq!(
            rule,
            "meta iifname \"br-source\" oifname \"tailscale0\" tcp dport 443 meta mark set 0xdf meta mark set mark and 0xff00ffff or 0x40000 accept"
        );
    }
}
