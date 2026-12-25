// Copyright Pit Kleyersburg <pitkley@googlemail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified or distributed
// except according to those terms.

//! This module holds the types related to configuration processing and rule creation.

use crate::{FirewallBackend, errors::*, types::*, util::FutureExt};
use anyhow::{anyhow, bail};
use bollard::{
    Docker,
    models::{ContainerSummary, EndpointResource, Network},
    query_parameters::ListContainersOptions,
};
use slog::{Logger, debug, o, trace};
use std::collections::HashMap as Map;

/// This trait allows a type to define its own processing rules. It is expected to return a list
/// of rules that can be applied with nft.
///
/// # Example
///
/// ```
/// # use dfw::FirewallBackend;
/// # use dfw::process::{Process, ProcessContext};
/// # use dfw::types::DFW;
/// # use anyhow::Error;
/// struct MyBackend;
/// impl FirewallBackend for MyBackend {
///     type Rule = String;
/// #    type Defaults = ();
///     type EgressRuleOptions = dfw::types::NoEgressRuleOptions;
///
///     fn apply(rules: Vec<String>, ctx: &ProcessContext<Self>) -> Result<(), Error> {
///         // Write code to apply the processed rules.
/// #        unimplemented!()
///     }
/// }
/// # impl Process<MyBackend> for DFW<MyBackend> {
/// #     fn process(&self, ctx: &ProcessContext<MyBackend>) -> Result<Option<Vec<String>>, Error> {
/// #         unimplemented!()
/// #     }
/// # }
/// struct MyType {
///     rules: Vec<String>,
/// }
///
/// impl Process<MyBackend> for MyType {
///     fn process(&self, ctx: &ProcessContext<MyBackend>) -> Result<Option<Vec<String>>, Error> {
///         let mut rules = Vec::new();
///         for rule in &self.rules {
///             rules.push(format!("add rule {}", rule));
///         }
///         Ok(Some(rules))
///     }
/// }
/// ```
pub trait Process<B: FirewallBackend>
where
    DFW<B>: Process<B>,
{
    /// Process the current type within the given [`ProcessContext`], returning zero or more rules
    /// to apply with nft.
    ///
    /// [`ProcessContext`]: struct.ProcessContext.html
    fn process(&self, ctx: &ProcessContext<B>) -> Result<Option<Vec<B::Rule>>>;
}

impl<B, T> Process<B> for Option<T>
where
    B: FirewallBackend,
    DFW<B>: Process<B>,
    T: Process<B>,
{
    fn process(&self, ctx: &ProcessContext<B>) -> Result<Option<Vec<B::Rule>>> {
        match self {
            Some(t) => t.process(ctx),
            None => Ok(None),
        }
    }
}

impl<B, T> Process<B> for Vec<T>
where
    B: FirewallBackend,
    DFW<B>: Process<B>,
    T: Process<B>,
{
    fn process(&self, ctx: &ProcessContext<B>) -> Result<Option<Vec<B::Rule>>> {
        let mut rules = Vec::new();
        for rule in self {
            if let Some(mut sub_rules) = rule.process(ctx)? {
                rules.append(&mut sub_rules);
            }
        }

        Ok(Some(rules))
    }
}

/// Enclosing struct to manage rule processing.
pub struct ProcessContext<'a, B>
where
    B: FirewallBackend,
    DFW<B>: Process<B>,
{
    pub(crate) docker: &'a Docker,
    pub(crate) dfw: &'a DFW<B>,
    pub(crate) container_map: Map<String, ContainerSummary>,
    pub(crate) network_map: Map<String, Network>,
    pub(crate) external_network_interfaces: Option<Vec<String>>,
    pub(crate) primary_external_network_interface: Option<String>,
    pub(crate) logger: Logger,
    pub(crate) dry_run: bool,
}

impl<'a, B> ProcessContext<'a, B>
where
    B: FirewallBackend,
    DFW<B>: Process<B>,
{
    pub(crate) fn all_bridges(&self) -> Result<Vec<String>> {
        let mut bridges = Vec::new();
        for network in self.network_map.values() {
            if let Some(name) = docker_bridge_name(network)? {
                bridges.push(name);
            }
        }
        bridges.sort_unstable();
        bridges.dedup();
        Ok(bridges)
    }

    // GlobalDefaults handles the built-in bridge separately for host and egress policies.
    pub(crate) fn user_bridges(&self) -> impl Iterator<Item = Result<String>> {
        self.network_map
            .iter()
            .filter(|(name, _)| name.as_str() != "bridge")
            .filter_map(|(_, network)| docker_bridge_name(network).transpose())
    }

    /// Create a new instance of `ProcessDFW` for rule processing.
    pub fn new(
        docker: &'a Docker,
        dfw: &'a DFW<B>,
        processing_options: &'a ProcessingOptions,
        logger: &'a Logger,
        dry_run: bool,
    ) -> Result<ProcessContext<'a, B>> {
        B::validate_config(dfw)?;
        let logger = logger.new(o!());

        let list_containers_options = match processing_options.container_filter {
            ContainerFilter::All => None,
            ContainerFilter::Running => Some(ListContainersOptions {
                filters: Some([("status".into(), vec!["running".into()])].into()),
                ..Default::default()
            }),
        };
        let containers = docker.list_containers(list_containers_options).sync()?;
        debug!(logger, "Got list of containers";
               o!("containers" => format!("{:#?}", containers)));

        let container_map = get_container_map(&containers);
        trace!(logger, "Got map of containers";
               o!("container_map" => format!("{:#?}", container_map)));

        let networks = docker.list_networks(None).sync()?;
        debug!(logger, "Got list of networks";
               o!("networks" => format!("{:#?}", networks)));

        let network_map = get_network_map(&networks).ok_or_else(|| anyhow!("no networks found"))?;
        trace!(logger, "Got map of networks";
               o!("network_map" => format!("{:#?}", network_map)));

        let external_network_interfaces = dfw
            .global_defaults
            .external_network_interfaces
            .as_ref()
            .cloned();
        let primary_external_network_interface = external_network_interfaces
            .as_ref()
            .and_then(|v| v.first())
            .map(|s| s.to_owned());

        Ok(ProcessContext {
            docker,
            dfw,
            container_map,
            network_map,
            external_network_interfaces,
            primary_external_network_interface,
            logger,
            dry_run,
        })
    }

    /// Start the processing using the configuration given at creation.
    pub fn process(&mut self) -> Result<()> {
        let rules = Process::<B>::process(self.dfw, self)?;
        if let Some(rules) = rules {
            B::apply(rules, self)?;
        }

        Ok(())
    }
}

/// Option to filter the containers to be processed
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerFilter {
    /// Process all containers, i.e. don't filter.
    All,
    /// Only process running containers.
    Running,
}

/// Options to configure the processing procedure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessingOptions {
    /// Option to filter the containers to be processed, see
    /// [`ContainerFilter`](enum.ContainerFilter.html).
    pub container_filter: ContainerFilter,
}

impl Default for ProcessingOptions {
    fn default() -> Self {
        ProcessingOptions {
            container_filter: ContainerFilter::All,
        }
    }
}

pub(crate) fn is_concrete_interface(interface: &str) -> bool {
    // Linux interface names are at most 15 bytes, excluding the terminating NUL.
    !matches!(interface, "" | "." | "..")
        && interface.len() <= 15
        && interface
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

pub(crate) fn docker_bridge_name(network: &Network) -> Result<Option<String>> {
    if network.driver.as_deref() != Some("bridge") {
        return Ok(None);
    }
    if let Some(name) = network
        .options
        .as_ref()
        .and_then(|options| options.get("com.docker.network.bridge.name"))
        .filter(|name| !name.is_empty())
    {
        // Interface names from Docker must never become firewall expressions or wildcards.
        if !is_concrete_interface(name) {
            bail!("unsupported Docker bridge interface name {name:?}");
        }
        return Ok(Some(name.clone()));
    }
    let Some(id) = network.id.as_deref() else {
        return Ok(None);
    };
    let prefix = id
        .get(..12)
        .filter(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| anyhow!("invalid Docker network ID {id:?}"))?;
    Ok(Some(format!("br-{prefix}")))
}

pub(crate) struct ContainerDnatEndpoints {
    pub source_bridges: Vec<String>,
    pub source_ip: Option<std::net::Ipv4Addr>,
    pub destination_ip: std::net::Ipv4Addr,
}

pub(crate) fn container_dnat_endpoints<B>(
    rule: &ContainerDNATRule,
    ctx: &ProcessContext<B>,
) -> Result<Option<ContainerDnatEndpoints>>
where
    B: FirewallBackend,
    DFW<B>: Process<B>,
{
    let (source_bridges, source_ip) = if let Some(network_name) = &rule.src_network {
        let Some(network) = ctx.network_map.get(network_name) else {
            return Ok(None);
        };
        let Some(bridge) = docker_bridge_name(network)? else {
            return Ok(None);
        };
        let source_ip = if let Some(container) = &rule.src_container {
            let Some(network_id) = network.id.as_deref() else {
                return Ok(None);
            };
            let Some(ip) =
                get_network_for_container(ctx.docker, &ctx.container_map, container, network_id)?
                    .as_ref()
                    .and_then(container_ipv4)
            else {
                return Ok(None);
            };
            Some(ip)
        } else {
            None
        };
        (vec![bridge], source_ip)
    } else {
        if rule.src_container.is_some() {
            bail!("a container-DNAT rule with src_container requires src_network");
        }
        let bridges = ctx.all_bridges()?;
        (bridges, None)
    };

    let Some(network_id) = ctx
        .network_map
        .get(&rule.dst_network)
        .and_then(|n| n.id.as_deref())
    else {
        return Ok(None);
    };
    let Some(destination_ip) = get_network_for_container(
        ctx.docker,
        &ctx.container_map,
        &rule.dst_container,
        network_id,
    )?
    .as_ref()
    .and_then(container_ipv4) else {
        return Ok(None);
    };

    Ok(Some(ContainerDnatEndpoints {
        source_bridges,
        source_ip,
        destination_ip,
    }))
}

pub(crate) fn get_network_for_container(
    docker: &Docker,
    container_map: &Map<String, ContainerSummary>,
    container_name: &str,
    network_id: &str,
) -> Result<Option<EndpointResource>> {
    if let Some(container) = container_map.get(container_name) {
        let network = match docker.inspect_network(network_id, None).sync() {
            Ok(network) => network,
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        Ok(network.containers.and_then(|containers| {
            container
                .id
                .as_ref()
                .and_then(|container_id| containers.get(container_id).cloned())
        }))
    } else {
        Ok(None)
    }
}

pub(crate) fn container_ipv4(endpoint: &EndpointResource) -> Option<std::net::Ipv4Addr> {
    endpoint
        .ipv4_address
        .as_deref()?
        .split('/')
        .next()?
        .parse()
        .ok()
}

pub(crate) fn get_container_map(containers: &[ContainerSummary]) -> Map<String, ContainerSummary> {
    let mut container_map: Map<String, ContainerSummary> = Map::new();
    for container in containers {
        if let Some(names) = &container.names {
            for name in names {
                container_map.insert(
                    name.clone().trim_start_matches('/').to_owned(),
                    container.clone(),
                );
            }
        }
    }

    container_map
}

pub(crate) fn get_network_map(networks: &[Network]) -> Option<Map<String, Network>> {
    let mut network_map: Map<String, Network> = Map::new();
    for network in networks {
        if let Some(name) = &network.name {
            network_map.insert(name.clone(), network.clone());
        }
    }

    if network_map.is_empty() {
        None
    } else {
        Some(network_map)
    }
}

pub(crate) fn generate_marker(components: &[&str]) -> String {
    format!("DFW-MARKER:{}", components.join(";"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_options_override_the_network_id_only_for_bridges() {
        let mut network = Network {
            driver: Some("bridge".into()),
            id: Some("0123456789abcdef".into()),
            ..Default::default()
        };
        assert_eq!(
            docker_bridge_name(&network).unwrap().as_deref(),
            Some("br-0123456789ab")
        );
        for (name, expected) in [("", "br-0123456789ab"), ("br-custom", "br-custom")] {
            network.options = Some([("com.docker.network.bridge.name".into(), name.into())].into());
            assert_eq!(
                docker_bridge_name(&network).unwrap().as_deref(),
                Some(expected)
            );
        }
        network.driver = Some("host".into());
        assert_eq!(docker_bridge_name(&network).unwrap(), None);
    }

    #[test]
    fn bridge_names_cannot_introduce_wildcard_matches() {
        for name in ["br-*", "br-+"] {
            let network = Network {
                driver: Some("bridge".into()),
                options: Some([("com.docker.network.bridge.name".into(), name.into())].into()),
                ..Default::default()
            };
            assert!(docker_bridge_name(&network).is_err());
        }
    }
}
