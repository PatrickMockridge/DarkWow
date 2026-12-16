# P2P Network

> [RESEARCH] This document contains research notes and design exploration alongside
> implemented features. For the current P2P implementation status, see the
> [SHIPPING table in intro.md](../../intro.md) and [Network Types](../network-types.md).

We instantiate a `p2p` network and call `start()`. This will begin
running a single p2p network until `stop()` is called.

There are six session types:

* `InboundSession`, concerned with incoming connections
* `OutboundSession`, concerned with outgoing connections
* `ManualSession`, for manually configured peers
* `SeedSyncSession`, which connects to seed nodes to populate the hosts pool and finishes once synced (feature-gated; the wallet build omits it)
* `RefineSession`, which probes greylist entries and promotes responsive peers (feature-gated; the wallet build omits it)
* `DirectSession`, for direct peer connections

The wallet's `net-wallet` feature compiles four sessions: inbound, outbound, manual and direct.

Connections are made by either `Acceptor` or `Connector` for incoming
or outgoing respectively. They have multiple transport types; see
`src/net/transport/` for the full list.

Connections are then wrapped in a `Channel` abstraction which allows
protocols to be attached. Custom application protocols live under `src/net/protocol/`
(there is no `fd` binary in this tree; `fud` is the file-sharing daemon). Also see the
following tutorial:

* [Understanding Protocols](../../learn/dchat/creating-dchatd/protocols.md)

The P2P network is formalized in the ρ-calculus as replicated process nets
(see [Type System §10](../type-system.md#10--p2p-network-as-replicated-process-nets)).
A `P2p` instance maps to a concurrent composition of processes communicating
through typed channels: `ProtocolAddress | ProtocolVersion | ...`.
The three-tier feature gate — `ProcessNet(wallet) ⊂ ProcessNet(node) ⊂
ProcessNet(full)` — defines which processes are available at each tier
(see [Wallet vs Daemon](../wallet-vs-daemon.md) for the per-tier breakdown).

## Outbound Session

The outbound session is responsible to ensure the hosts pool is
populated, either through currently connected nodes or using the seed
session. It performs this algorithm:

1. Start $N$ slots, and a sleeping peer discovery process

Then each slot performs this algorithm:

1. If no addresses matching our filters are in the hosts pool then:
    1. Wakeup the peer discovery process. This does nothing if peer
       discovery is already active.
    2. Peer discovery tries first 2 times to poll the current network
       if there are connected nodes, otherwise it will do a seed server
       sync.
    3. Peer discovery then wakes any sleeping slots and goes back to
       sleep.

## Hostlist filtering

Nodes maintain a hostlist with five `HostColor` lists: **Grey** (recently
received hosts pending refinement), **White** (hosts that passed refinement,
shared with peers), **Gold** (hosts we have connected to in the outbound/direct
session), **Black** (hostile hosts, blocked until the ban expires after
`BLACKLIST_EXPIRY_SECS` = 3600 s), and **Dark** (hosts with unsupported
transports, shared with peers but not used locally, cleared daily). Each
hostlist entry is a tuple of two parts, a URL address and a `last_seen` data
field, which is a timestamp of the last time the peer was interacted with.

The lists are ordered chronologically according to `last_seen`, with the
most recently seen peers at the top of the list. Maximum sizes are: White
5000, Grey 2000, Dark 1000, Black 10000; Gold has no maximum length (it is
limited by connection slots) (`src/net/hosts.rs:79-86,206-215`). If a list
reaches its maximum, the peers with the oldest `last_seen` fields are removed.

Each time a node receives info about a set of peers, the info is inserted into
its greylist (Grey). To discover peers, nodes broadcast `GetAddr` messages.
Upon receiving a `GetAddr` message, peers reply with an `Addr` message
containing their White list. The requester inserts the received peer data into
its greylist.

The refine session periodically probes randomly selected Grey peers. If a peer
is responsive, it is promoted to White with an updated `last_seen` field;
otherwise it is removed from Grey. When an outbound or direct connection is
established, that host is promoted to Gold (`src/net/session/mod.rs:288-303`).

`OutboundSession` selects connections preferring Gold, then White, then Grey
(subject to configuration such as the known-peer percentage and
`disable_greys`). If there are not enough Gold entries it draws from White,
and if not enough White entries it draws from Grey.

This design has been largely informed by the [Monero p2p
algo](https://eprint.iacr.org/2019/411.pdf)

## Seed Error Protocol

When a seed node (lilith) cannot fulfill a request, it sends a structured
`SeedErrorMessage` (wire name `"seederr"`) before disconnecting. This replaces
the previous behavior where failures produced a dead TCP socket with no
diagnostic output.

Error codes follow HTTP-style categorization:

### 4xx — Client Error

The requester did something wrong. **Do NOT retry without changing the request.**

| Code | Name | When sent | Example |
|------|------|-----------|---------|
| 400 | Bad Request | Message payload exceeds `MAX_BYTES`, deserialization failure, or malformed encoding | `"invalid message: getaddr (payload exceeds limit or malformed)"` |
| 401 | Protocol Version Mismatch | `app_name` or `app_version` incompatible during version handshake | `"app_name mismatch: ours=dwowd peer=dwow-wallet"` |
| 403 | Forbidden | Magic bytes mismatch — peer is on the wrong network, or is banned/blacklisted | `"magic bytes mismatch: expected [68,82,75,87], got [0,0,0,0] — wrong network"` |
| 404 | Unknown Message Type | No dispatcher registered for the received command name | `"unknown message type: getblocks"` |
| 406 | No Matching Transports | All requested transports were filtered out by the `TRANSPORT_COMBOS` allowlist | `"no matching transports: requested=['socks5'] supported=['tcp+tls','tor',...]"` |
| 429 | Rate Limited | Metering limit exceeded | *Defined but never sent on-wire — sending to a rate-limited peer amplifies DoS, so the connection is dropped silently* |

### 5xx — Server Error

The request is valid but the seed cannot fulfill it. **MAY retry with backoff.**

| Code | Name | When sent | Example |
|------|------|-----------|---------|
| 500 | Internal Seed Error | Unexpected/unhandled failure in seed processing | `"internal error: storage read failed"` |
| 503 | Hostlist Empty | Seed has no peers in Gold/White/Dark lists to share | `"hostlist empty, no peers available"` |
| 504 | Upstream Timeout | Version exchange timed out — seed didn't respond in time | `"version exchange timed out — seed may be overloaded or unreachable"` |

### Metering

Each connection may send at most 3 `SeedErrorMessage` responses. Beyond that
limit, errors are silently dropped to prevent DoS amplification (cf. Bitcoin
Core PR #15437 removing the `reject` message for the same reason).

### Receiving Side

The `ProtocolSeed` error handler on the connecting side categorizes received
errors and logs retry guidance:

- **4xx → `error!`**: `"Client error (4xx) — will NOT retry"`
- **5xx → `warn!`**: `"Server error (5xx) — may retry with backoff"`

This gives operators an immediate action hint from the error code range alone,
without needing to memorize individual code meanings.

### Wire Format

```
SeedErrorMessage {
    code: u32,       // HTTP-style numeric error code
    reason: String,  // Human-readable reason string (max ~255 bytes)
}
```

Wire name: `"seederr"`. Defined in `src/net/message.rs` alongside the other
P2P message types. Dispatchers are registered in `Channel::setup_dispatchers()`.

## Security

### Design Considerations

* Mitigate attacks to a reasonable degree. Ensuring complete coverage
  against attacks is infeasible and likely introduces significant
  latency into protocols.
* Primarily target the p2p network running over anonymity networks like
  Tor, i2p or Nym. This means we cannot rely on node addresses being
  reliable. Even on the clearnet, attackers can easily obtain large
  numbers of proxy addresses.

The main attacks are:

* **Sybil attack**. A malicious actor tries to subvert the network
  using sockpuppet nodes. For example false signalling using version
  messages on the p2p network.
* **Eclipse attack**. Targets a single node, through a p2p MitM attack
  where the malicious actor controls all the traffic you see. For
  example they might send you a payment, then want to doublespend
  without you knowing about it.
* **Denial of Service**. Usually happens when a node is overloaded by
  too much data being sent.

From [libp2p2 DoS mitigation](
https://docs.libp2p.io/concepts/security/dos-mitigation/): "An attack
is considered viable if it takes fewer resources to execute than the
damage it does. In other words, if the payoff is higher than the
investment it is a viable attack and should be mitigated."

### Common Mitigations

* **Backoff/falloff**. This is the strategy implemented in Bitcoin.
  This can be bad when arbitrary limits are implemented since we slow
  down traffic for no reason.
* **Choking controller**. BitTorrent no longer uses naive tit-for-tat,
  instead libtorrent implements an anti-leech seeding algo from the
  paper [Improving BitTorrent: A Simple Approach](https://qed.usc.edu/papers/ChowGM08.pdf),
  which is focused on distributing bandwidth to all peers. See also
  [libtorrent/src/choker.cpp](https://github.com/arvidn/libtorrent/blob/RC_2_0/src/choker.cpp).
    * All p2p messages will have a score which represents workload for
      the node. There is a hard limit, and in general the choker will
      try to balance the scores between all available channels.
    * Opening the connection itself has a score with inbound
      connections assigned more cost than outgoing ones.
* **Smart ban**. Malicious peers which violate protocols are hard
  banned. For example sending the wrong data for a chunk.
    * See the method `channel.ban()` which immediately disconnects and
      blacklists the address.
    * DarkWow terms: bans expire (`BLACKLIST_EXPIRY_SECS`), and the wallet
      (`BanPolicy::Relaxed`) never bans its fixed configured peers.
* **uTP congestion control**. BitTorrent implements a UDP protocol with
  its own congestion control. We could do such a similar strategy
  with the addition of removing ordering. This reduces protocol latency
  mitigating attacks. See [libtorrent.org/utp.html](https://libtorrent.org/utp.html)
  for more info.
    * Maybe less important if we use alternative networks like Tor or
      i2p.
* **White, gray and black lists**. See section 2.2 of [Exploring the Monero P2P Network](https://eprint.iacr.org/2019/411.pdf)
  for details of this algorithm. This aids with network connectivity,
  avoiding netsplits which could make the network more susceptible to
  eclipse/sybil attacks (large scale MiTM).
    * See: [Refine Session](https://github.com/PatrickMockridge/DarkWow/blob/linear-master/src/net/session/refine_session.rs)
* **Protocol-level reputation system**. You have a keypair, which
  accrues more trust from the network. Nodes gossip trust metrics.
    * See [AnonRep: Towards Tracking-Resistant Anonymous Reputation](https://www.usenix.org/system/files/conference/nsdi16/nsdi16-paper-zhai.pdf)
    * Also the discussion in
      [Semaphore RLN, rate limiting nullifier for spam prevention in anonymous p2p setting](https://ethresear.ch/t/semaphore-rln-rate-limiting-nullifier-for-spam-prevention-in-anonymous-p2p-setting/5009)
* **Reduce blast radius**. The p2p subsystem should run on its own
  dedicated executor, separate from database lookups or other system
  operations.
* **fail2ban**
* **Optimized blockchain database**. Most databases are written for
 interleaved reads and writes as well as deletion. Blockchains follow a
 different pattern of infrequent writes being mostly append-only, and
 requiring weaker guarantees.

### Protocol Suggestions

Core protocols should be modeled and analyzed with DoS protections
added. Below are suggestions to start the investigation.

* Do not forward orphan txs or blocks.
* Drop all double spend txs.
    * Alternatively require a higher fee if we want to enable replace
      by fee.
    * Do not forward double spend txs.
* Do not forward the same object (block, transaction .etc) to the same
  peer twice. Violation results in `channel.ban()`.
* Very low fee txs are rate limited.
* Limit orphan txs.
* Drop large or unusual orphan transactions to limit damage.
* Consider a verification cache to prevent attacks that try to trigger
  re-verification of stored orphan txs. Also limit the size of the
  cache.
  See [Fixed vulnerability explanation: Why the signature cache is a DoS protection.](https://bitcointalk.org/index.php?topic=136422.0)
* Perform more expensive checks later in tx validation.
* Nodes will only relay valid transactions with a certain fee amount.
  More expensive transactions require a higher fee.
* Complex operations such as requesting data can be mitigated by
  tracking the number of requests from a peer.
    * Attackers may attempt flooding invs for invalid data. The peer
      responds with get data but that object doesn't exist using up
      precious bandwidth. Limit both the rate of invs to 2/s and size
      of items to 35.
    * Also loops can cause an issue if triggered by the network. This
      should be carefully analyzed and flattened if possible, otherwise
      they should be guarded against attack.

### Customizable Policy

Apps should be able to configure:

* Reject hosts, for example based off current overall resource
  utilization or the host addr.
> Note: we have a configurable setting called `blacklist` which allows
> us to reject hosts by addr.
* Accounting abstraction for scoring connections.

## Structured Gossip

Block propagation uses structured fan-out gossip instead of flood broadcast.
This is the ρ-calculus `GossipStructured(b)` process (see
[Type System §10.2](../type-system.md#10-2-blockchain-path---structured-gossip)).

**Algorithm**: The `broadcast_block()` function at
`bin/dwowd/src/proto/linear_broadcast.rs:206-256` selects `k = ⌈log₂(N)⌉`
randomly chosen peers and sends the block only to those peers. The fan-out
factor reduces total message count from O(N²) (flood) to O(k·N) (structured)
and propagation rounds from O(N) to O(log N). When N ≤ 2, the function falls
back to flood broadcast — with fewer than 3 peers, fan-out = flood.

**Receive-side relay.** Both the miner and the receive-side relay call `fan_out_block`
(`linear_broadcast.rs:349,532`); the `p2p.broadcast()` flood path remains only as the
≤2-peer fallback. The "known limitation" this paragraph used to record described a
flood relay that has since been replaced — the comment at `:349` records the C1 rule.

**Performance**:

| Model | Messages per block | Propagation rounds |
|---|---|---|
| Flood | O(N²) | O(N) |
| Fan-out (k = log₂ N) | O(k·N) | O(log N) |

For a 1,000-node network, fan-out reduces messages from ~1,000,000 to
~10,000 per block — a 100× reduction.

See also: [Observer](../observer.md) (relay behavior),
[Sync Protocol](../sync-protocol.md) (block propagation flow).

## Swarming

TODO: research how this is handled on bittorrent. How do we lookup
nodes in the swarm? Does the network maintain routing tables? Is this
done through a DHT like Kademlia?

Swarming means more efficient downloading of data specific to a certain
subset. A new p2p instance is spawned with a clean hosts table. This
subnetwork is self contained.

An application is for example DarkIRC where everyday a new message sync
group is spawned. With swarming, you would connect to nodes maintaining this
particular day's message history.

The feature allows overlaying multiple different features in a single
network such as tau, darkirc and so on. New networks require nodes to
bootstrap, but with swarming, we reduce all these networks to a single
bootstrap. The overlay network maintaining the routing tables is a kind
of decentralized lilith which keeps track of all the swarms.

Possibly a post-mainnet feature depending on the scale of architectural
changes or new code required in the net submodule.

To faciliate this future upgrade, we have made the peer discovery
process a generic trait called `PeerDiscoveryBase`. Currently there is
only one imeplementation, `PeerDiscovery`, which implements the peer
discovery process in outbound sesssion. In the future
`PeerDiscoveryBase` can be implemented to make new forms of peer
discovery (i.e. subnets vs overlay peer discovery processes).

## Scoring Subsystem

Connections should maintain a scoring system. Protocols can increment
the score.

The score backs off exponentially. If the watermark is crossed then the
connection is dropped.

### Libp2p resource manager

In libp2p, resource usage is constrained by a `Resource Manager` that
defines resource usage limits. The `Resource Manager` checks whether
a given request is within a limit and returns an error if it exceeds
a limit.

Resources are deliminated by _Resource Management Scopes_. Each scope
has a corresponding limit that resources cannot exceed.

Limits are calculated by measuring the following resources: 

* Memory 

* File descriptors

* Connections (Inbound connections have stricter limits than outbound
connections)

* Streams: an object of interaction between nodes (~analogous to
`Channel`). Streams are not metered directly- rather they are
constrained within the protocol and service scope (defined below).
Inbound streams are more tightly controlled than outbound streams.

Resource Management Scopes are hierarchial and downstream resource
usage is aggregated at higher levels.

 ```
System
  +------------> Transient.............+................+
  |                                    .                .
  +------------>  Service------------- . ----------+    .
  |                                    .           |    .
  +------------->  Protocol----------- . ----------+    .
  |                                    .           |    .
  +-------------->* Peer               \/          |    .
                     +------------> Connection     |    .
                     |                             \/   \/
                     +--------------------------->  Stream
```

* System scope: top level scope. Nests all other scopes and defines
  global hard limits.
* Transcient scope: scope of resources still being established, e.g. a
  connection prior to a handshake.
* Service (analogous to `Session`) scopes. Logical groupings of streams
  that implement protocol flow and may additionally consume resources
  such memory.
* Protocol scopes. Faciliates backwards compatiability since nodes can
  run multiple protocols (incl. old ones) with constrained resource
  usage.
* Peer scopes. Sets a total limit on the resource usage of an individual
  peer.
* Connection scopes. Constrains resource usage by a single connection.
  Starts monitoring when the connection begins and ends when connection
  ends.
* Stream (analogous to `Channel`) scopes. Begins when a stream is
  created and ends when the stream is closed.
* User transaction scopes. A generic extension to the resource manager
  that can be implemented by a programmer.

There is also:

* Allowlist System scope
* Allowlist Transcient scope 

These are System and Transcient scopes for the `allowlist`, which is a
list of honest peer anagolous to our `goldlist`. Allowlist scopes can
continue to use (and meter) resources while the System scope has
already reached its limit (to protect against ellipse attack).

Limits have a default setting that can be configured. It's also
possible to scale limits with a particular config that allows for
scaling to different machines.

### DarkWow p2p resource manager

The goal is to make something simple that we can extend later if
necessary given how it behaves in the wild. We have simplified the
libp2p `Resource management scopes` into a straightforward hierarchy:

```
            node
              +
           channel
              +
       +------|------+
       +             +
    message       protocol

```

Resource usage is calculated from `Message` and `Protocol` and stored
in `Channel`. We can sum the total resources by adding the total amount
of resources used by each channel using the `p2p` method `channels()`,
(this is easy since `Channel` has access to `p2p` via a weak ptr).

Resources are arranged in a struct called `AbstractComputer` which
contains resource usage indicators such as: CPU, Memory, hard disk,
bandwidth, etc.

The `ScoringSubsystem` monitors scoring actions such as `send_message`
or `recv_message` (and other actions that make use of resources defined
by the `AbstractComputer`) and increments the resource usage.

There is also a `Controller` that defines limits and decides on what
action to take when a given limit has been breached (such as
`channel.ban()`, `channel.throttle()` (TODO), or `choke()`, `snub()`
etc (also TODO). It is important that the limits set by the
`Controller` are configurable and can be injected in at runtime since
`Message` and `Protocol` are dynamic, user-defined types.

TODO:
* implement `ScoringSubsystem`, `AbstractComputer`, and `Controller`.

#### Channel Scoring

We start with a score that keeps track of the resources used.
Concretely the resources are: CPU, bandwidth, memory, disk space - any
computing source. But to keep things simple, lets condense these
measures into just two: work (representing CPU) and bytes
(bandwidth/memory). These are primarily the main cause of resource
starvation anyway (disk space is cheap).

```
struct ScoreTable {
    /// CPU
    work: u32,
    /// Memory and bandwidth
    bytes: u32
}
```

There is an existing trait `Message`. We add a new trait method that
takes a message and returns its score:

```
impl Message for FooMessage {
    fn score(&self) -> ScoreTable {
        // calculate the score of this message depending on its data
    }

    // ...
}
```

We store the scores like this:

```
struct ScoringMetric {
    scores: VecDeque<(Timestamp, ScoreTable)>,
}

impl ScoringMetric {
    fn add(&mut self, score: ScoreTable) {
        self.scores.push((Timestamp::now(), score));
    }
}
```

The channels then store a `scores: ScoringMetric`. When it receives a
message then:

1. Call `scores.update()` which does:
    1. Apply an exponential decay to all the scores.
    2. Call `scores.pop_front()` for any scores who are below the
      threshold (they have expired).
2. Get the score of the received message.
3. Store the score and timestamp in the vec.

This logic is implemented in a `ScoringMetric` class.

Now summing the vec will give you the cumulative score. Depending on
how high this score is, we will:

* Throttle the channel's incoming messages before processing them.
* `channel.ban()`.

#### Protocol Scoring

The same mechanism can also be used by protocols, however mostly we can
probably just use the channel scoring for most usecases as a good
enough approximation. However there might be tight edge situations like
the current message sync which require more fine grained control.

In which case the protocol will instantiate its own `ScoringMetric` and
keep track itself including calling ban on the channel.

#### Tracking the Remote

The remote will ban us if we cross the limit. So our channel must also
have a `scores_remote` which keeps track of *our* score (how the remote
sees us). If we start getting too high then ease up on the messages to
avoid getting blacklisted `channel.ban()` called on us.
