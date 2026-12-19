# The short LAN configuration

A local network is a small amount of information written down many times: once
in a forward zone, once in a reverse zone, once in a DHCP server's static
bindings. This describes it once, as a list of `{Name, Ip, Mac}` tuples plus a
block of defaults, and derives the rest.

Further networks are described by `subnet` blocks of the same shape, and hosts
that other tools add and remove by themselves live in separate include files;
see [More than one network](#more-than-one-network).

Nothing here replaces the native configuration. Zones written out in full are
loaded first and always win; see [Interaction with native zones](#interaction-with-native-zones).

## Turning it on

```erlang
{erldns, [
    {lan, #{file => "priv/lan.config"}}
]}
```

The value may also be a bare path (`{lan, "priv/lan.config"}`), or a map
carrying `defaults` and `hosts` inline instead of naming a file. Keys given
inline alongside `file` override the ones the file provides, which is how one
shared `lan.config` can still be pinned per node.

Without a `lan` key none of this runs: no zones are generated, no DHCP socket is
opened, and `erldns` behaves exactly as it did before.

## The file

Terms ending in a full stop, in the format `file:consult/1` reads. `defaults`
and `hosts` describe the primary network; `subnet`, `include` and `watch` are
optional and covered further down.

```erlang
{defaults, [
    {domain, "home.lan"},
    {network, "192.168.1.0/24"},
    {dhcp, [{pool, {"192.168.1.100", "192.168.1.199"}}]},
    {forwarders, ["1.1.1.1", "9.9.9.9"]}
]}.

{hosts, [
    {gw, "192.168.1.1", "52:54:00:aa:bb:01"},
    {nas, "192.168.1.10", "52:54:00:aa:bb:02", [{aliases, [files, backup]}]},
    {printer, "192.168.1.20", "52:54:00:aa:bb:03"}
]}.
```

Addresses may be written as strings or as tuples; hardware addresses as
`"52:54:00:aa:bb:01"`, `"52-54-00-aa-bb-01"` or a six-element tuple. Names may
be atoms, strings or binaries, and a name ending in a dot is taken as already
absolute rather than being qualified with the domain.

### Hosts

| Form | Meaning |
| --- | --- |
| `{Name, Ip}` | An A record and a PTR record, no DHCP |
| `{Name, Ip, Mac}` | The above plus a static DHCP binding |
| `{Name, Ip, Mac, Opts}` | The above with per-host options |

`Mac` may be `undefined` to describe a host in DNS only. Per-host options:

| Option | Meaning |
| --- | --- |
| `{aliases, [Name]}` | CNAME records pointing at this host |
| `{ttl, Seconds}` | Overrides the default TTL for this host's records |
| `{no_dhcp, true}` | Keep the address out of DHCP, keep it in DNS |
| `{no_ptr, true}` | No reverse record, for a second name on one address |
| `{dhcp_options, [Option]}` | Extra DHCP options for this client only |

### Defaults

| Key | Default |
| --- | --- |
| `domain` | `"lan"` |
| `network` | The `/24` around the first host, with a log line saying so |
| `router` | The first address of the network |
| `dns` | The address of the first nameserver, else the router |
| `ttl` | `3600` |
| `ns` | The host sitting on the router address, else the first host |
| `soa` | See below |
| `dhcp` | See below |
| `forwarders` | `[]`, which leaves the server purely authoritative |

`network` accepts `"192.168.1.0/24"` or `{{192,168,1,0}, 24}`. Prefixes shorter
than `/8` are refused: the reverse zone would cover most of the address space.

`router` may be set to `none` on a network without a gateway, which drops the
router record from the DHCP reply.

`soa` is a proplist; each key defaults on its own.

| Key | Default |
| --- | --- |
| `mname` | The first nameserver |
| `rname` | `hostmaster` in the domain |
| `serial` | Seconds since 2000-01-01 at load time |
| `refresh` / `retry` / `expire` | `86400` / `7200` / `1209600` |
| `minimum` | The zone's `ttl` |

`forwarders` is a list of addresses, or `{Address, Port}` tuples for a resolver
on a non-standard port. It is read from the primary network only.

`name` names the network in logs and in the lease tables; it defaults to
`primary` for the `defaults` block and is given by the `subnet` block otherwise.

### The `dhcp` block

| Key | Default |
| --- | --- |
| `enabled` | `true` once any host has a hardware address or a pool is set |
| `pool` | none; static bindings only |
| `lease_time` | `43200` (12 hours) |
| `renewal_time` / `rebinding_time` | Half and seven eighths of the lease |
| `server_id` | The first `dns` address, else the router |
| `port` | `67` |
| `bind` | `any` |
| `interface` | none |
| `on_bind_error` | `log` |
| `options` | `[]`, extra DHCP options for every client |

`bind` should stay on the wildcard address. A client with no address yet sends
to 255.255.255.255, and a socket bound to one address will not see it. To pick
one network card on a machine with several, use `interface` (`{interface,
"eth0"}`), which binds the socket to the device instead. That needs
`CAP_NET_RAW` on Linux.

`on_bind_error` decides what happens when port 67 cannot be opened, which
usually means the process is not root or another DHCP daemon is installed.
`log` records the reason and carries on serving DNS; `crash` refuses to start.

## More than one network

A router that also serves a second network — virtual machines on another host, a
guest network, a lab segment — describes it with a `subnet` block taking exactly
the keys of `defaults`, plus its own `hosts`:

```erlang
{subnet, qemu, [
    {domain, "qemu"},
    {network, "10.77.0.0/24"},
    {router, "10.77.0.1"},
    {dns, ["192.168.1.1"]},
    {ns, ["gw.home.lan."]},
    {dhcp, [{pool, {"10.77.0.200", "10.77.0.250"}}]}
]}.
```

Blocks may be repeated, and each one gets its own zones, its own DHCP options and
its own lease table. The `defaults` block stays the primary network: it is the
one a broadcast DHCP request is served from, the one `forwarders` is read from,
and the one a host of unknown address falls back to.

### Include files

```erlang
{include, "lan.d/*.config"}.
```

The glob is relative to the directory of the configuration file. The files it
matches carry host entries and nothing else, as bare tuples, as a `hosts` list,
or both:

```erlang
{"arch-i2", "10.77.0.100", "52:54:00:1a:2b:3c"}.
{"arch-i3", "10.77.0.101", "52:54:00:1a:2b:3d"}.
```

Each host joins the subnet whose network contains its address, so a tool that
adds and removes machines only ever writes its own file and never touches the
hand-written configuration. A host whose address falls in no declared network
joins the primary one.

### Watching

The configuration file and every include file are checked every `{watch, 5000}`
milliseconds — their names, sizes and modification times. When something
changed, the file is re-read and the zones are reinstalled; when nothing did,
nothing happens, so zone versions do not churn. `{watch, false}` turns this off
and leaves `erldns_lan:reload/0` as the only way in.

A file that does not parse is reported and the running configuration is kept.
The next tick tries again, so correcting the file is enough to recover.

## What gets generated

For the example above, with `192.168.1.0/24`:

`home.lan` — SOA, NS, an A record per host, a CNAME per alias.

`1.168.192.in-addr.arpa` — SOA, NS, a PTR record per host.

Reverse zones follow the network prefix rounded down to a whole octet: a `/24`
through `/32` produces `C.B.A.in-addr.arpa`, a `/16` produces `B.A.in-addr.arpa`,
a `/8` produces `A.in-addr.arpa`. Hosts outside the declared network still get
their records, in a reverse zone of their own.

RFC 2317 delegation for prefixes longer than `/24` is not generated; the records
land in the enclosing `/24` zone, which is what a network with no delegated
reverse authority wants.

## Interaction with native zones

The order is the one you would write by hand: the native `zones` configuration
is loaded first, then the defaults, then the short entries.

When a generated zone has a name that a native zone already occupies, the two
are merged rather than one replacing the other. Every native record is kept, and
a generated record is added only where no record of the same name and type
already exists. So a hand-written `home.lan` zone file with its own SOA, NS and a
few special records keeps all of them, and the short form fills in the A and PTR
records for the machines.

A log line at `info` reports how many records were kept and how many added.

What a zone held before the first generated record went into it is remembered,
so a host that disappears from the configuration also disappears from the zone,
while hand-written records stay. A zone that the configuration stops describing
altogether is removed if it was generated, and otherwise restored to the records
it had.

Two subnets sharing a domain are installed as one zone, keeping the apex of the
first of them.

## DHCP

A host with a hardware address gets that address and nothing else; there is no
negotiation to go wrong. Unknown clients are served from `pool` when one is
configured, skipping any address a host already claims, and are otherwise not
answered at all.

Allocation from the pool is sticky: a client keeps being offered the address it
had for as long as nobody else holds it. Leases live in memory only. After a
restart the server does not remember them, and clients that come back asking for
the address they hold are confirmed, so in practice nothing moves.

### Relay agents

A request that arrives with `giaddr` set has passed through a relay agent, which
puts its own address on the client's network there. That address picks the
subnet: the client is given an address out of that subnet's pool or its static
bindings, told that subnet's netmask, router and resolvers, and the reply goes
back to `giaddr` port 67 for the relay to deliver. A `giaddr` in no declared
network is not answered.

A request that arrives as a broadcast, without `giaddr`, is served from the
primary network. A UDP socket cannot say which card a broadcast came in on, so on
a machine serving several networks directly — rather than through relays — bind
one `erldns` per network with `interface`, or let the relays do the routing.

Current leases, across all subnets, from a shell attached to the node:

```erlang
erldns_dhcp_server:leases().
```

## Recursion

`erldns` has no recursive resolver; `erldns_resolver_recursive` is a stub that
clears the RA bit. With `forwarders` set, `erldns_forwarder` answers anything
outside the local zones by asking an upstream resolver, over UDP with a TCP
retry when the answer is truncated. Put it in the pipeline in place of the stub:

```erlang
{packet_pipeline, [
    erldns_edns,
    erldns_questions,
    erldns_query_throttle,
    erldns_packet_cache,
    erldns_forwarder,
    erldns_resolver,
    erldns_dnssec,
    erldns_sorter,
    erldns_section_counter,
    erldns_packet_cache,
    erldns_empty_verification
]}
```

Forwarded answers are cached for 30 seconds by default
(`{forwarder_cache_ttl, Seconds}`, `0` to disable), and each upstream is given
2 seconds to answer before the next one is tried
(`{forwarder_timeout, Milliseconds}`). This is forwarding, not iteration from the
root: there is no DNSSEC validation here, and the upstream resolver is trusted.

## Reloading

```erlang
erldns_lan:reload().
```

Re-reads the file, its include files and reinstalls the generated zones, which
the watcher described above also does on its own. A configuration that does not
parse is reported and the running one is left alone. Running DHCP leases survive
the reload; the DHCP socket and its settings do not change until the node
restarts, so `port`, `bind` and `interface` take effect only then.
