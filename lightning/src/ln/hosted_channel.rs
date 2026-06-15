// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Hosted channel state management.
//!
//! Hosted channels are an optional overlay protocol. This manager intentionally keeps hosted state
//! separate from [`ChannelManager`](crate::ln::channelmanager::ChannelManager) and exposes only the
//! small pieces that routing, payment, persistence, and peer IO need.

use bitcoin::constants::ChainHash;
use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::{Hash, HashEngine};
use bitcoin::script::ScriptBuf;
use bitcoin::secp256k1::PublicKey;

use crate::ln::msgs::{self, ErrorAction, LightningError};
use crate::ln::peer_handler::CustomMessageHandler;
use crate::ln::types::ChannelId;
use crate::ln::wire;
use crate::routing::gossip::RoutingFees;
use crate::routing::router::{RouteHint, RouteHintHop};
use crate::types::features::{InitFeatures, NodeFeatures};
use crate::util::hash_tables::{new_hash_map, HashMap};
use crate::util::persist::KVStoreSync;
use crate::util::ser::{Readable, Writeable, Writer};

use crate::io;
use crate::prelude::*;
use crate::sync::Mutex;
use core::convert::Infallible;
use core::ops::Deref;

/// The primary namespace under which [`HostedChannelManager`] state is persisted.
pub const HOSTED_CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE: &str = "hosted_channel_manager";
/// The secondary namespace under which [`HostedChannelManager`] state is persisted.
pub const HOSTED_CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE: &str = "";
/// The key under which [`HostedChannelManager`] state is persisted.
pub const HOSTED_CHANNEL_MANAGER_PERSISTENCE_KEY: &str = "manager";

const DEFAULT_CLTV_EXPIRY_DELTA: u16 = 144;

/// Whether this node is the client or host for a hosted channel.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum HostedChannelRole {
	/// We are the client. The remote node hosts the channel.
	Client,
	/// We are the host. The remote node is the client.
	Host,
}

impl Writeable for HostedChannelRole {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		match self {
			Self::Client => 0u8.write(w),
			Self::Host => 1u8.write(w),
		}
	}
}

impl Readable for HostedChannelRole {
	fn read<R: io::Read>(r: &mut R) -> Result<Self, msgs::DecodeError> {
		match u8::read(r)? {
			0 => Ok(Self::Client),
			1 => Ok(Self::Host),
			_ => Err(msgs::DecodeError::InvalidValue),
		}
	}
}

/// High-level hosted channel state.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum HostedChannelStatus {
	/// An invoke/init exchange is in progress.
	Pending,
	/// A last cross-signed state is known and the channel can be considered usable.
	Open,
	/// A peer proposed a state override. Callers must decide whether to accept it.
	OverrideProposed,
}

impl Writeable for HostedChannelStatus {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		match self {
			Self::Pending => 0u8.write(w),
			Self::Open => 1u8.write(w),
			Self::OverrideProposed => 2u8.write(w),
		}
	}
}

impl Readable for HostedChannelStatus {
	fn read<R: io::Read>(r: &mut R) -> Result<Self, msgs::DecodeError> {
		match u8::read(r)? {
			0 => Ok(Self::Pending),
			1 => Ok(Self::Open),
			2 => Ok(Self::OverrideProposed),
			_ => Err(msgs::DecodeError::InvalidValue),
		}
	}
}

/// A hosted channel snapshot exposed to routing/payment callers.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct HostedChannelDetails {
	/// The node id for the hosted counterparty.
	pub counterparty_node_id: PublicKey,
	/// The stable hosted channel id.
	pub channel_id: ChannelId,
	/// The private short channel id used in route hints.
	pub short_channel_id: Option<u64>,
	/// Our role in the hosted channel.
	pub role: HostedChannelRole,
	/// The current state.
	pub status: HostedChannelStatus,
	/// Our balance according to the latest accepted hosted state.
	pub local_balance_msat: u64,
	/// The counterparty balance according to the latest accepted hosted state.
	pub remote_balance_msat: u64,
	/// Our update counter according to the latest accepted hosted state.
	pub local_updates: u32,
	/// The counterparty update counter according to the latest accepted hosted state.
	pub remote_updates: u32,
	/// Hosted channel parameters negotiated with the peer.
	pub init_hosted_channel: Option<msgs::InitHostedChannel>,
}

/// Errors returned by hosted channel state APIs.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum HostedChannelError {
	/// There is no hosted channel for the given peer.
	UnknownChannel,
	/// The requested action is not valid in the current state.
	InvalidState,
	/// The update would decrease a hosted update counter.
	StaleUpdate,
	/// The HTLC amount is below the channel's minimum.
	BelowMinimum,
	/// The HTLC amount exceeds the available hosted balance or in-flight limit.
	InsufficientCapacity,
	/// The channel has reached its maximum accepted HTLC count.
	TooManyAcceptedHtlcs,
	/// Persistence failed.
	PersistenceFailed,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct HostedChannelState {
	counterparty_node_id: PublicKey,
	channel_id: ChannelId,
	chain_hash: Option<ChainHash>,
	role: HostedChannelRole,
	status: HostedChannelStatus,
	refund_scriptpubkey: ScriptBuf,
	init_hosted_channel: Option<msgs::InitHostedChannel>,
	last_cross_signed_state: Option<msgs::LastCrossSignedState>,
	pending_state_update: Option<msgs::StateUpdate>,
	pending_state_override: Option<msgs::StateOverride>,
	pending_resize: Option<msgs::ResizeChannel>,
	announcement_signature: Option<msgs::AnnouncementSignature>,
	branding: Option<msgs::HostedChannelBranding>,
	short_channel_id: Option<u64>,
	local_balance_msat: u64,
	remote_balance_msat: u64,
	local_updates: u32,
	remote_updates: u32,
	outbound_htlc_count: u16,
	inbound_htlc_count: u16,
	outbound_in_flight_msat: u64,
	inbound_in_flight_msat: u64,
}

impl HostedChannelState {
	fn details(&self) -> HostedChannelDetails {
		HostedChannelDetails {
			counterparty_node_id: self.counterparty_node_id,
			channel_id: self.channel_id,
			short_channel_id: self.short_channel_id,
			role: self.role,
			status: self.status,
			local_balance_msat: self.local_balance_msat,
			remote_balance_msat: self.remote_balance_msat,
			local_updates: self.local_updates,
			remote_updates: self.remote_updates,
			init_hosted_channel: self.init_hosted_channel.clone(),
		}
	}

	fn can_send_htlc(&self, amount_msat: u64) -> Result<(), HostedChannelError> {
		if self.status != HostedChannelStatus::Open {
			return Err(HostedChannelError::InvalidState);
		}
		let init = self.init_hosted_channel.as_ref().ok_or(HostedChannelError::InvalidState)?;
		if amount_msat < init.htlc_minimum_msat {
			return Err(HostedChannelError::BelowMinimum);
		}
		if self.outbound_htlc_count >= init.max_accepted_htlcs {
			return Err(HostedChannelError::TooManyAcceptedHtlcs);
		}
		let new_in_flight = self.outbound_in_flight_msat.saturating_add(amount_msat);
		if new_in_flight > init.max_htlc_value_in_flight_msat
			|| amount_msat > self.local_balance_msat
		{
			return Err(HostedChannelError::InsufficientCapacity);
		}
		Ok(())
	}

	fn can_receive_htlc(&self, amount_msat: u64) -> Result<(), HostedChannelError> {
		if self.status != HostedChannelStatus::Open {
			return Err(HostedChannelError::InvalidState);
		}
		let init = self.init_hosted_channel.as_ref().ok_or(HostedChannelError::InvalidState)?;
		if amount_msat < init.htlc_minimum_msat {
			return Err(HostedChannelError::BelowMinimum);
		}
		if self.inbound_htlc_count >= init.max_accepted_htlcs {
			return Err(HostedChannelError::TooManyAcceptedHtlcs);
		}
		let new_in_flight = self.inbound_in_flight_msat.saturating_add(amount_msat);
		if new_in_flight > init.max_htlc_value_in_flight_msat
			|| amount_msat > self.remote_balance_msat
		{
			return Err(HostedChannelError::InsufficientCapacity);
		}
		Ok(())
	}
}

impl Writeable for HostedChannelState {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		self.counterparty_node_id.write(w)?;
		self.channel_id.write(w)?;
		self.chain_hash.write(w)?;
		self.role.write(w)?;
		self.status.write(w)?;
		self.refund_scriptpubkey.write(w)?;
		self.init_hosted_channel.write(w)?;
		self.last_cross_signed_state.write(w)?;
		self.pending_state_update.write(w)?;
		self.pending_state_override.write(w)?;
		self.pending_resize.write(w)?;
		self.announcement_signature.write(w)?;
		self.branding.write(w)?;
		self.short_channel_id.write(w)?;
		self.local_balance_msat.write(w)?;
		self.remote_balance_msat.write(w)?;
		self.local_updates.write(w)?;
		self.remote_updates.write(w)?;
		self.outbound_htlc_count.write(w)?;
		self.inbound_htlc_count.write(w)?;
		self.outbound_in_flight_msat.write(w)?;
		self.inbound_in_flight_msat.write(w)
	}
}

impl Readable for HostedChannelState {
	fn read<R: io::Read>(r: &mut R) -> Result<Self, msgs::DecodeError> {
		Ok(Self {
			counterparty_node_id: Readable::read(r)?,
			channel_id: Readable::read(r)?,
			chain_hash: Readable::read(r)?,
			role: Readable::read(r)?,
			status: Readable::read(r)?,
			refund_scriptpubkey: Readable::read(r)?,
			init_hosted_channel: Readable::read(r)?,
			last_cross_signed_state: Readable::read(r)?,
			pending_state_update: Readable::read(r)?,
			pending_state_override: Readable::read(r)?,
			pending_resize: Readable::read(r)?,
			announcement_signature: Readable::read(r)?,
			branding: Readable::read(r)?,
			short_channel_id: Readable::read(r)?,
			local_balance_msat: Readable::read(r)?,
			remote_balance_msat: Readable::read(r)?,
			local_updates: Readable::read(r)?,
			remote_updates: Readable::read(r)?,
			outbound_htlc_count: Readable::read(r)?,
			inbound_htlc_count: Readable::read(r)?,
			outbound_in_flight_msat: Readable::read(r)?,
			inbound_in_flight_msat: Readable::read(r)?,
		})
	}
}

struct HostedChannelManagerState {
	our_node_id: PublicKey,
	channels: Vec<HostedChannelState>,
}

impl Writeable for HostedChannelManagerState {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		self.our_node_id.write(w)?;
		(self.channels.len() as u64).write(w)?;
		for channel in self.channels.iter() {
			channel.write(w)?;
		}
		Ok(())
	}
}

impl Readable for HostedChannelManagerState {
	fn read<R: io::Read>(r: &mut R) -> Result<Self, msgs::DecodeError> {
		let our_node_id = Readable::read(r)?;
		let channel_count: u64 = Readable::read(r)?;
		let mut channels = Vec::with_capacity(core::cmp::min(channel_count, 1024) as usize);
		for _ in 0..channel_count {
			channels.push(Readable::read(r)?);
		}
		Ok(Self { our_node_id, channels })
	}
}

/// A standalone hosted channel state machine and persistence container.
///
/// This manager implements the hosted message hooks on [`CustomMessageHandler`]. It does not route
/// payments through [`ChannelManager`](crate::ln::channelmanager::ChannelManager); instead callers
/// can query route hints and HTLC eligibility and then drive their own hosted payment handling.
pub struct HostedChannelManager<K: Deref>
where
	K::Target: KVStoreSync,
{
	our_node_id: PublicKey,
	kv_store: K,
	channels: Mutex<HashMap<PublicKey, HostedChannelState>>,
	pending_messages: Mutex<Vec<(PublicKey, msgs::HostedChannelMessage)>>,
}

impl<K: Deref> HostedChannelManager<K>
where
	K::Target: KVStoreSync,
{
	/// Constructs a new hosted channel manager, loading persisted state if present.
	pub fn new(our_node_id: PublicKey, kv_store: K) -> Result<Self, HostedChannelError> {
		let mut channel_map = new_hash_map();
		match kv_store.read(
			HOSTED_CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
			HOSTED_CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
			HOSTED_CHANNEL_MANAGER_PERSISTENCE_KEY,
		) {
			Ok(bytes) => {
				let mut cursor = io::Cursor::new(bytes);
				let persisted: HostedChannelManagerState = Readable::read(&mut cursor)
					.map_err(|_| HostedChannelError::PersistenceFailed)?;
				if persisted.our_node_id != our_node_id {
					return Err(HostedChannelError::PersistenceFailed);
				}
				for channel in persisted.channels {
					channel_map.insert(channel.counterparty_node_id, channel);
				}
			},
			Err(e) if e.kind() == io::ErrorKind::NotFound => {},
			Err(_) => return Err(HostedChannelError::PersistenceFailed),
		}

		Ok(Self {
			our_node_id,
			kv_store,
			channels: Mutex::new(channel_map),
			pending_messages: Mutex::new(Vec::new()),
		})
	}

	/// Returns the deterministic hosted channel id for a pair of node ids.
	pub fn hosted_channel_id(first: PublicKey, second: PublicKey) -> ChannelId {
		let first = first.serialize();
		let second = second.serialize();
		let (lesser, greater) = if first < second { (first, second) } else { (second, first) };
		let mut engine = Sha256::engine();
		engine.input(&lesser);
		engine.input(&greater);
		ChannelId::from_bytes(Sha256::from_engine(engine).to_byte_array())
	}

	/// Persists all hosted channel state.
	pub fn persist(&self) -> Result<(), HostedChannelError> {
		let channels = self.channels.lock().unwrap().values().cloned().collect();
		let persisted = HostedChannelManagerState { our_node_id: self.our_node_id, channels };
		self.kv_store
			.write(
				HOSTED_CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
				HOSTED_CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
				HOSTED_CHANNEL_MANAGER_PERSISTENCE_KEY,
				persisted.encode(),
			)
			.map_err(|_| HostedChannelError::PersistenceFailed)
	}

	/// Queues an `invoke_hosted_channel` message and records the pending hosted channel locally.
	pub fn invoke_hosted_channel(
		&self, host_node_id: PublicKey, chain_hash: ChainHash, refund_scriptpubkey: ScriptBuf,
		secret: Vec<u8>, short_channel_id: Option<u64>,
	) -> Result<ChannelId, HostedChannelError> {
		let channel_id = Self::hosted_channel_id(self.our_node_id, host_node_id);
		let state = HostedChannelState {
			counterparty_node_id: host_node_id,
			channel_id,
			chain_hash: Some(chain_hash),
			role: HostedChannelRole::Client,
			status: HostedChannelStatus::Pending,
			refund_scriptpubkey: refund_scriptpubkey.clone(),
			init_hosted_channel: None,
			last_cross_signed_state: None,
			pending_state_update: None,
			pending_state_override: None,
			pending_resize: None,
			announcement_signature: None,
			branding: None,
			short_channel_id,
			local_balance_msat: 0,
			remote_balance_msat: 0,
			local_updates: 0,
			remote_updates: 0,
			outbound_htlc_count: 0,
			inbound_htlc_count: 0,
			outbound_in_flight_msat: 0,
			inbound_in_flight_msat: 0,
		};
		self.channels.lock().unwrap().insert(host_node_id, state);
		self.pending_messages.lock().unwrap().push((
			host_node_id,
			msgs::HostedChannelMessage::InvokeHostedChannel(msgs::InvokeHostedChannel {
				chain_hash,
				refund_scriptpubkey,
				secret,
			}),
		));
		self.persist()?;
		Ok(channel_id)
	}

	/// Adds or replaces a hosted channel from a last cross-signed state.
	pub fn add_channel_from_lcss(
		&self, counterparty_node_id: PublicKey, lcss: msgs::LastCrossSignedState,
		short_channel_id: Option<u64>,
	) -> Result<ChannelId, HostedChannelError> {
		let channel_id = Self::hosted_channel_id(self.our_node_id, counterparty_node_id);
		let state = state_from_lcss(
			self.our_node_id,
			counterparty_node_id,
			channel_id,
			lcss,
			short_channel_id,
		);
		self.channels.lock().unwrap().insert(counterparty_node_id, state);
		self.persist()?;
		Ok(channel_id)
	}

	/// Returns a snapshot of all known hosted channels.
	pub fn list_channels(&self) -> Vec<HostedChannelDetails> {
		self.channels.lock().unwrap().values().map(|channel| channel.details()).collect()
	}

	/// Returns a standard route hint for each open hosted channel with a private short channel id.
	pub fn route_hints(&self) -> Vec<RouteHint> {
		self.channels
			.lock()
			.unwrap()
			.values()
			.filter_map(|channel| {
				let init = channel.init_hosted_channel.as_ref()?;
				if channel.status != HostedChannelStatus::Open {
					return None;
				}
				let short_channel_id = channel.short_channel_id?;
				Some(RouteHint(vec![RouteHintHop {
					src_node_id: channel.counterparty_node_id,
					short_channel_id,
					fees: RoutingFees { base_msat: 0, proportional_millionths: 0 },
					cltv_expiry_delta: DEFAULT_CLTV_EXPIRY_DELTA,
					htlc_minimum_msat: Some(init.htlc_minimum_msat),
					htlc_maximum_msat: Some(core::cmp::min(
						init.max_htlc_value_in_flight_msat,
						channel.remote_balance_msat,
					)),
				}]))
			})
			.collect()
	}

	/// Returns whether a new outbound hosted HTLC can be sent to `counterparty_node_id`.
	pub fn can_send_htlc(
		&self, counterparty_node_id: &PublicKey, amount_msat: u64,
	) -> Result<(), HostedChannelError> {
		self.channels
			.lock()
			.unwrap()
			.get(counterparty_node_id)
			.ok_or(HostedChannelError::UnknownChannel)?
			.can_send_htlc(amount_msat)
	}

	/// Records a new outbound hosted HTLC and increments the local hosted update counter.
	pub fn register_outbound_htlc(
		&self, counterparty_node_id: &PublicKey, amount_msat: u64,
	) -> Result<u32, HostedChannelError> {
		let mut channels = self.channels.lock().unwrap();
		let channel =
			channels.get_mut(counterparty_node_id).ok_or(HostedChannelError::UnknownChannel)?;
		channel.can_send_htlc(amount_msat)?;
		channel.local_balance_msat = channel.local_balance_msat.saturating_sub(amount_msat);
		channel.outbound_in_flight_msat =
			channel.outbound_in_flight_msat.saturating_add(amount_msat);
		channel.outbound_htlc_count = channel.outbound_htlc_count.saturating_add(1);
		channel.local_updates = channel.local_updates.saturating_add(1);
		let next_counter = channel.local_updates;
		drop(channels);
		self.persist()?;
		Ok(next_counter)
	}

	/// Returns whether a new incoming hosted HTLC can be accepted from `counterparty_node_id`.
	pub fn can_receive_htlc(
		&self, counterparty_node_id: &PublicKey, amount_msat: u64,
	) -> Result<(), HostedChannelError> {
		self.channels
			.lock()
			.unwrap()
			.get(counterparty_node_id)
			.ok_or(HostedChannelError::UnknownChannel)?
			.can_receive_htlc(amount_msat)
	}

	/// Records a new incoming hosted HTLC and increments the remote hosted update counter.
	pub fn register_incoming_htlc(
		&self, counterparty_node_id: &PublicKey, amount_msat: u64,
	) -> Result<u32, HostedChannelError> {
		let mut channels = self.channels.lock().unwrap();
		let channel =
			channels.get_mut(counterparty_node_id).ok_or(HostedChannelError::UnknownChannel)?;
		channel.can_receive_htlc(amount_msat)?;
		channel.remote_balance_msat = channel.remote_balance_msat.saturating_sub(amount_msat);
		channel.inbound_in_flight_msat = channel.inbound_in_flight_msat.saturating_add(amount_msat);
		channel.inbound_htlc_count = channel.inbound_htlc_count.saturating_add(1);
		channel.remote_updates = channel.remote_updates.saturating_add(1);
		let next_counter = channel.remote_updates;
		drop(channels);
		self.persist()?;
		Ok(next_counter)
	}

	/// Resolves an incoming hosted HTLC, updating balances and counters.
	pub fn resolve_incoming_htlc(
		&self, counterparty_node_id: &PublicKey, amount_msat: u64, fulfilled: bool,
	) -> Result<u32, HostedChannelError> {
		let mut channels = self.channels.lock().unwrap();
		let channel =
			channels.get_mut(counterparty_node_id).ok_or(HostedChannelError::UnknownChannel)?;
		if channel.inbound_htlc_count == 0 || amount_msat > channel.inbound_in_flight_msat {
			return Err(HostedChannelError::InvalidState);
		}
		channel.inbound_htlc_count -= 1;
		channel.inbound_in_flight_msat -= amount_msat;
		if fulfilled {
			channel.local_balance_msat = channel.local_balance_msat.saturating_add(amount_msat);
		} else {
			channel.remote_balance_msat = channel.remote_balance_msat.saturating_add(amount_msat);
		}
		channel.local_updates = channel.local_updates.saturating_add(1);
		let next_counter = channel.local_updates;
		drop(channels);
		self.persist()?;
		Ok(next_counter)
	}

	/// Queues a hosted channel state update for a peer.
	pub fn send_state_update(
		&self, counterparty_node_id: PublicKey, state_update: msgs::StateUpdate,
	) -> Result<(), HostedChannelError> {
		self.pending_messages
			.lock()
			.unwrap()
			.push((counterparty_node_id, msgs::HostedChannelMessage::StateUpdate(state_update)));
		Ok(())
	}

	/// Queues a hosted channel resize request for a peer and records it locally.
	pub fn request_resize(
		&self, counterparty_node_id: PublicKey, resize: msgs::ResizeChannel,
	) -> Result<(), HostedChannelError> {
		let mut channels = self.channels.lock().unwrap();
		let channel =
			channels.get_mut(&counterparty_node_id).ok_or(HostedChannelError::UnknownChannel)?;
		channel.pending_resize = Some(resize.clone());
		drop(channels);
		self.pending_messages
			.lock()
			.unwrap()
			.push((counterparty_node_id, msgs::HostedChannelMessage::ResizeChannel(resize)));
		self.persist()
	}

	/// Applies a pending resize after external signature validation.
	pub fn accept_resize(
		&self, counterparty_node_id: &PublicKey, new_capacity_satoshis: u64,
	) -> Result<(), HostedChannelError> {
		let mut channels = self.channels.lock().unwrap();
		let channel =
			channels.get_mut(counterparty_node_id).ok_or(HostedChannelError::UnknownChannel)?;
		let mut init =
			channel.init_hosted_channel.clone().ok_or(HostedChannelError::InvalidState)?;
		init.channel_capacity_msat = new_capacity_satoshis.saturating_mul(1000);
		channel.init_hosted_channel = Some(init);
		channel.pending_resize = None;
		drop(channels);
		self.persist()
	}

	/// Applies a pending state override after external signature validation.
	pub fn accept_state_override(
		&self, counterparty_node_id: &PublicKey,
	) -> Result<(), HostedChannelError> {
		let mut channels = self.channels.lock().unwrap();
		let channel =
			channels.get_mut(counterparty_node_id).ok_or(HostedChannelError::UnknownChannel)?;
		let override_msg =
			channel.pending_state_override.clone().ok_or(HostedChannelError::InvalidState)?;
		if override_msg.local_updates < channel.remote_updates
			|| override_msg.remote_updates < channel.local_updates
		{
			return Err(HostedChannelError::StaleUpdate);
		}
		let capacity_msat = channel
			.init_hosted_channel
			.as_ref()
			.ok_or(HostedChannelError::InvalidState)?
			.channel_capacity_msat;
		channel.remote_balance_msat = override_msg.local_balance_msat;
		channel.local_balance_msat = capacity_msat.saturating_sub(override_msg.local_balance_msat);
		channel.remote_updates = override_msg.local_updates;
		channel.local_updates = override_msg.remote_updates;
		channel.pending_state_override = None;
		channel.status = HostedChannelStatus::Open;
		drop(channels);
		self.persist()
	}

	fn handle_lcss(
		&self, sender_node_id: PublicKey, lcss: msgs::LastCrossSignedState,
	) -> Result<(), HostedChannelError> {
		let channel_id = Self::hosted_channel_id(self.our_node_id, sender_node_id);
		let mut channels = self.channels.lock().unwrap();
		channels.insert(
			sender_node_id,
			state_from_lcss(self.our_node_id, sender_node_id, channel_id, lcss, None),
		);
		drop(channels);
		self.persist()
	}

	fn handle_state_update(
		&self, sender_node_id: PublicKey, update: msgs::StateUpdate,
	) -> Result<(), HostedChannelError> {
		let mut channels = self.channels.lock().unwrap();
		let channel =
			channels.get_mut(&sender_node_id).ok_or(HostedChannelError::UnknownChannel)?;
		if update.local_updates < channel.remote_updates
			|| update.remote_updates < channel.local_updates
		{
			return Err(HostedChannelError::StaleUpdate);
		}
		channel.remote_updates = update.local_updates;
		channel.local_updates = update.remote_updates;
		channel.pending_state_update = Some(update);
		drop(channels);
		self.persist()
	}
}

impl<K: Deref> wire::CustomMessageReader for HostedChannelManager<K>
where
	K::Target: KVStoreSync,
{
	type CustomMessage = Infallible;

	fn read<R: io::Read>(
		&self, _message_type: u16, _buffer: &mut R,
	) -> Result<Option<Self::CustomMessage>, msgs::DecodeError> {
		Ok(None)
	}
}

impl<K: Deref> CustomMessageHandler for HostedChannelManager<K>
where
	K::Target: KVStoreSync,
{
	fn handle_custom_message(
		&self, _msg: Infallible, _sender_node_id: PublicKey,
	) -> Result<(), LightningError> {
		unreachable!()
	}

	fn handle_hosted_channel_message(
		&self, msg: msgs::HostedChannelMessage, sender_node_id: PublicKey,
	) -> Result<(), LightningError> {
		let result = match msg {
			msgs::HostedChannelMessage::InitHostedChannel(init) => {
				let mut channels = self.channels.lock().unwrap();
				let channel = match channels.get_mut(&sender_node_id) {
					Some(channel) => channel,
					None => return Err(hosted_lightning_error(HostedChannelError::UnknownChannel)),
				};
				channel.init_hosted_channel = Some(init);
				drop(channels);
				self.persist()
			},
			msgs::HostedChannelMessage::LastCrossSignedState(lcss) => {
				self.handle_lcss(sender_node_id, lcss)
			},
			msgs::HostedChannelMessage::StateUpdate(update) => {
				self.handle_state_update(sender_node_id, update)
			},
			msgs::HostedChannelMessage::StateOverride(override_msg) => {
				let mut channels = self.channels.lock().unwrap();
				let channel = match channels.get_mut(&sender_node_id) {
					Some(channel) => channel,
					None => return Err(hosted_lightning_error(HostedChannelError::UnknownChannel)),
				};
				channel.pending_state_override = Some(override_msg);
				channel.status = HostedChannelStatus::OverrideProposed;
				drop(channels);
				self.persist()
			},
			msgs::HostedChannelMessage::ResizeChannel(resize) => {
				let mut channels = self.channels.lock().unwrap();
				let channel = match channels.get_mut(&sender_node_id) {
					Some(channel) => channel,
					None => return Err(hosted_lightning_error(HostedChannelError::UnknownChannel)),
				};
				channel.pending_resize = Some(resize);
				drop(channels);
				self.persist()
			},
			msgs::HostedChannelMessage::HostedChannelBranding(branding) => {
				let mut channels = self.channels.lock().unwrap();
				let channel = match channels.get_mut(&sender_node_id) {
					Some(channel) => channel,
					None => return Err(hosted_lightning_error(HostedChannelError::UnknownChannel)),
				};
				channel.branding = Some(branding);
				drop(channels);
				self.persist()
			},
			msgs::HostedChannelMessage::AnnouncementSignature(signature) => {
				let mut channels = self.channels.lock().unwrap();
				let channel = match channels.get_mut(&sender_node_id) {
					Some(channel) => channel,
					None => return Err(hosted_lightning_error(HostedChannelError::UnknownChannel)),
				};
				channel.announcement_signature = Some(signature);
				drop(channels);
				self.persist()
			},
			msgs::HostedChannelMessage::InvokeHostedChannel(_)
			| msgs::HostedChannelMessage::AskBrandingInfo(_)
			| msgs::HostedChannelMessage::QueryPublicHostedChannels(_)
			| msgs::HostedChannelMessage::ReplyPublicHostedChannelsEnd(_)
			| msgs::HostedChannelMessage::QueryPreimages(_)
			| msgs::HostedChannelMessage::ReplyPreimages(_)
			| msgs::HostedChannelMessage::HostedState(_) => Ok(()),
		};

		result.map_err(hosted_lightning_error)
	}

	fn get_and_clear_pending_msg(&self) -> Vec<(PublicKey, Self::CustomMessage)> {
		Vec::new()
	}

	fn get_and_clear_pending_hosted_channel_msg(
		&self,
	) -> Vec<(PublicKey, msgs::HostedChannelMessage)> {
		core::mem::take(&mut *self.pending_messages.lock().unwrap())
	}

	fn peer_disconnected(&self, _their_node_id: PublicKey) {}

	fn peer_connected(
		&self, _their_node_id: PublicKey, _msg: &msgs::Init, _inbound: bool,
	) -> Result<(), ()> {
		Ok(())
	}

	fn provided_node_features(&self) -> NodeFeatures {
		NodeFeatures::empty()
	}

	fn provided_init_features(&self, _their_node_id: PublicKey) -> InitFeatures {
		InitFeatures::empty()
	}
}

fn state_from_lcss(
	_our_node_id: PublicKey, counterparty_node_id: PublicKey, channel_id: ChannelId,
	lcss: msgs::LastCrossSignedState, short_channel_id: Option<u64>,
) -> HostedChannelState {
	let role = if lcss.is_host { HostedChannelRole::Client } else { HostedChannelRole::Host };
	let local_balance_msat = lcss.remote_balance_msat;
	let remote_balance_msat = lcss.local_balance_msat;
	let local_updates = lcss.remote_updates;
	let remote_updates = lcss.local_updates;
	let refund_scriptpubkey = lcss.last_refund_scriptpubkey.clone();
	let init_hosted_channel = Some(lcss.init_hosted_channel.clone());
	let inbound_htlc_count = lcss.outgoing_htlcs.len() as u16;
	let outbound_htlc_count = lcss.incoming_htlcs.len() as u16;
	let inbound_in_flight_msat =
		lcss.outgoing_htlcs.iter().fold(0u64, |acc, htlc| acc.saturating_add(htlc.amount_msat));
	let outbound_in_flight_msat =
		lcss.incoming_htlcs.iter().fold(0u64, |acc, htlc| acc.saturating_add(htlc.amount_msat));
	HostedChannelState {
		counterparty_node_id,
		channel_id,
		chain_hash: None,
		role,
		status: HostedChannelStatus::Open,
		refund_scriptpubkey,
		init_hosted_channel,
		last_cross_signed_state: Some(lcss),
		pending_state_update: None,
		pending_state_override: None,
		pending_resize: None,
		announcement_signature: None,
		branding: None,
		short_channel_id,
		local_balance_msat,
		remote_balance_msat,
		local_updates,
		remote_updates,
		outbound_htlc_count,
		inbound_htlc_count,
		outbound_in_flight_msat,
		inbound_in_flight_msat,
	}
}

fn hosted_lightning_error(err: HostedChannelError) -> LightningError {
	LightningError {
		err: format!("failed handling hosted channel message: {:?}", err),
		action: ErrorAction::IgnoreAndLog(crate::util::logger::Level::Debug),
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::sync::Arc;
	use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};

	struct TestStore {
		values: Mutex<HashMap<String, Vec<u8>>>,
	}

	impl TestStore {
		fn new() -> Self {
			Self { values: Mutex::new(new_hash_map()) }
		}
	}

	impl KVStoreSync for TestStore {
		fn read(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
		) -> Result<Vec<u8>, io::Error> {
			let full_key = format!("{}/{}/{}", primary_namespace, secondary_namespace, key);
			self.values
				.lock()
				.unwrap()
				.get(&full_key)
				.cloned()
				.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "not found"))
		}

		fn write(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
		) -> Result<(), io::Error> {
			let full_key = format!("{}/{}/{}", primary_namespace, secondary_namespace, key);
			self.values.lock().unwrap().insert(full_key, buf);
			Ok(())
		}

		fn remove(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str, _lazy: bool,
		) -> Result<(), io::Error> {
			let full_key = format!("{}/{}/{}", primary_namespace, secondary_namespace, key);
			self.values.lock().unwrap().remove(&full_key);
			Ok(())
		}

		fn list(
			&self, primary_namespace: &str, secondary_namespace: &str,
		) -> Result<Vec<String>, io::Error> {
			let prefix = format!("{}/{}/", primary_namespace, secondary_namespace);
			Ok(self
				.values
				.lock()
				.unwrap()
				.keys()
				.filter_map(|key| key.strip_prefix(&prefix).map(|key| key.to_string()))
				.collect())
		}
	}

	fn node_id(byte: u8) -> PublicKey {
		let secp = Secp256k1::new();
		let secret = SecretKey::from_slice(&[byte; 32]).unwrap();
		PublicKey::from_secret_key(&secp, &secret)
	}

	fn signature(byte: u8) -> bitcoin::secp256k1::ecdsa::Signature {
		let secp = Secp256k1::new();
		let secret = SecretKey::from_slice(&[byte; 32]).unwrap();
		let msg = Message::from_digest_slice(&[42; 32]).unwrap();
		secp.sign_ecdsa(&msg, &secret)
	}

	fn init_hosted_channel() -> msgs::InitHostedChannel {
		msgs::InitHostedChannel {
			max_htlc_value_in_flight_msat: 100_000,
			htlc_minimum_msat: 1_000,
			max_accepted_htlcs: 4,
			channel_capacity_msat: 1_000_000,
			initial_client_balance_msat: 400_000,
			features: vec![256, 32974],
		}
	}

	fn lcss(is_host: bool) -> msgs::LastCrossSignedState {
		msgs::LastCrossSignedState {
			is_host,
			last_refund_scriptpubkey: ScriptBuf::from(vec![1, 2, 3]),
			init_hosted_channel: init_hosted_channel(),
			block_day: 10,
			local_balance_msat: 600_000,
			remote_balance_msat: 400_000,
			local_updates: 3,
			remote_updates: 2,
			incoming_htlcs: Vec::new(),
			outgoing_htlcs: Vec::new(),
			remote_sig_of_local: signature(2),
			local_sig_of_remote: signature(3),
		}
	}

	#[test]
	fn hosted_channel_manager_persists_state_and_route_hints() {
		let store = Arc::new(TestStore::new());
		let our_node_id = node_id(4);
		let remote_node_id = node_id(5);
		let manager = HostedChannelManager::new(our_node_id, store.clone()).unwrap();
		manager.add_channel_from_lcss(remote_node_id, lcss(true), Some(42)).unwrap();

		assert!(manager.can_send_htlc(&remote_node_id, 50_000).is_ok());
		assert_eq!(manager.register_outbound_htlc(&remote_node_id, 50_000).unwrap(), 3);
		let hints = manager.route_hints();
		assert_eq!(hints.len(), 1);
		assert_eq!(hints[0].0[0].src_node_id, remote_node_id);
		assert_eq!(hints[0].0[0].short_channel_id, 42);

		let reloaded = HostedChannelManager::new(our_node_id, store).unwrap();
		let channels = reloaded.list_channels();
		assert_eq!(channels.len(), 1);
		assert_eq!(channels[0].local_balance_msat, 350_000);
		assert_eq!(channels[0].local_updates, 3);
	}

	#[test]
	fn hosted_channel_manager_handles_resize_and_override() {
		let store = Arc::new(TestStore::new());
		let our_node_id = node_id(6);
		let remote_node_id = node_id(7);
		let manager = HostedChannelManager::new(our_node_id, store).unwrap();
		manager.add_channel_from_lcss(remote_node_id, lcss(true), Some(43)).unwrap();

		let override_msg = msgs::StateOverride {
			block_day: 11,
			local_balance_msat: 700_000,
			local_updates: 4,
			remote_updates: 5,
			local_sig_of_remote: signature(8),
		};
		manager
			.handle_hosted_channel_message(
				msgs::HostedChannelMessage::StateOverride(override_msg),
				remote_node_id,
			)
			.unwrap();
		assert_eq!(manager.list_channels()[0].status, HostedChannelStatus::OverrideProposed);
		manager.accept_state_override(&remote_node_id).unwrap();
		let channel = manager.list_channels().remove(0);
		assert_eq!(channel.status, HostedChannelStatus::Open);
		assert_eq!(channel.local_balance_msat, 300_000);
		assert_eq!(channel.remote_balance_msat, 700_000);

		let resize = msgs::ResizeChannel { new_capacity_satoshis: 2_000, client_sig: signature(9) };
		manager.request_resize(remote_node_id, resize).unwrap();
		assert_eq!(manager.get_and_clear_pending_hosted_channel_msg().len(), 1);
		manager.accept_resize(&remote_node_id, 2_000).unwrap();
		assert_eq!(
			manager.list_channels()[0].init_hosted_channel.as_ref().unwrap().channel_capacity_msat,
			2_000_000
		);
	}
}
