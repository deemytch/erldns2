# The short LAN configuration

A local network is a small amount of information written down many times: once
in a forward zone, once in a reverse zone, once in a DHCP server's static
bindings. This describes it once, as a list of `{Name, Ip, Mac}` tuples plus a
block of defaults, and derives the rest.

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

Two terms, each ending in a full stop, in the format `file:consult/1` reads.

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
on a non-standard port.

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

## DHCP

A host with a hardware address gets that address and nothing else; there is no
negotiation to go wrong. Unknown clients are served from `pool` when one is
configured, skipping any address a host already claims, and are otherwise not
answered at all.

Allocation from the pool is sticky: a client keeps being offered the address it
had for as long as nobody else holds it. Leases live in memory only. After a
restart the server does not remember them, and clients that come back asking for
the address they hold are confirmed, so in practice nothing moves.

Current leases, from a shell attached to the node:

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

Re-reads the file and reinstalls the generated zones. A configuration that does
not parse is reported and the running one is left alone. Running DHCP leases
survive the reload; the DHCP socket and its settings do not change until the
node restarts.
