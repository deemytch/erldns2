-module(erldns_lan_config).
-moduledoc """
Reads the short LAN description and expands it into a full configuration.

The short form is a file of Erlang terms, consulted at run time, holding a
`defaults` block and a `hosts` list of `{Name, Ip, Mac}` tuples. Everything the
DNS zones and the DHCP server need is derived from those two blocks; see
`docs/lan.md` for the list of keys and what each one defaults to.

A further network is described by a `{subnet, Name, Settings}` block taking the
same keys as `defaults`, and `{include, "lan.d/*.config"}` pulls in files that
carry host entries only, which other tools can drop in and remove. A dropped-in
host joins the subnet whose network contains its address.

This module only reads and validates. Zone building lives in
`m:erldns_lan_zones` and the DHCP side in `m:erldns_dhcp_server`.
""".

-include_lib("kernel/include/logger.hrl").
-include_lib("kernel/include/file.hrl").

-export([load/0, load/1, expand/2]).
-export([format_ip/1, format_mac/1, network_of/2, host_by_mac/2]).
-export([primary/1, subnets/1, subnet_for/2, watch/1, changed/1]).

-export_type([config/0, lan/0, host/0, ip/0, mac/0, network/0]).

-define(LOG_META, #{domain => [erldns, lan]}).

-type ip() :: inet:ip4_address().
-type mac() :: {byte(), byte(), byte(), byte(), byte(), byte()}.
-type network() :: {ip(), 8..32}.

-doc "One machine of the LAN, expanded from a `{Name, Ip, Mac}` tuple.".
-type host() :: #{
    name := binary(),
    fqdn := binary(),
    ip := ip(),
    mac := undefined | mac(),
    aliases := [binary()],
    ttl := pos_integer(),
    dhcp := boolean(),
    ptr := boolean(),
    dhcp_options := [tuple()]
}.

-doc "One expanded subnet, as consumed by the zone builder and the DHCP server.".
-type config() :: #{
    name := binary(),
    domain := binary(),
    network := network(),
    netmask := ip(),
    broadcast := ip(),
    router := undefined | ip(),
    dns := [ip()],
    ttl := pos_integer(),
    ns := [binary()],
    soa := #{atom() => dynamic()},
    hosts := [host()],
    dhcp := #{atom() => dynamic()},
    forwarders := [{ip(), inet:port_number()}]
}.

-doc "Every subnet of the LAN, with the files it was read from.".
-type lan() :: #{
    file := undefined | file:name_all(),
    globs := [string()],
    watch := false | pos_integer(),
    sources := [{file:name_all(), term()}],
    subnets := [config(), ...]
}.

-doc "Read the LAN configuration named by the `lan` application environment key.".
-spec load() -> disabled | lan().
load() ->
    load(application:get_env(erldns, lan, undefined)).

-doc "Read a LAN configuration from a file path, or from an already inline map.".
-spec load(undefined | file:name_all() | map()) -> disabled | lan().
load(undefined) ->
    disabled;
load(Path) when is_list(Path); is_binary(Path) ->
    load(#{file => Path});
load(#{file := Path} = Source) ->
    case file:consult(Path) of
        {ok, Terms} ->
            Globs = globs(get_value(include, Terms, [])),
            Files = included(Path, Globs),
            %% Keys given inline in sys.config win over the file, so a release can
            %% ship one lan.config and still pin, say, the bind address per node.
            Inline = maps:get(defaults, Source, []),
            Subnets = expand_subnets(Terms, Inline, lists:append([hosts_of(F) || F <- Files])),
            ?LOG_INFO(
                #{
                    what => lan_config_read,
                    file => Path,
                    included => length(Files),
                    subnets => [N || #{name := N} <- Subnets],
                    hosts => lists:sum([length(H) || #{hosts := H} <- Subnets])
                },
                ?LOG_META
            ),
            #{
                file => Path,
                globs => Globs,
                watch => watch_interval(get_value(watch, Terms, 5000)),
                sources => [signature(F) || F <- [Path | Files]],
                subnets => Subnets
            };
        {error, enoent} ->
            ?LOG_WARNING(#{what => lan_config_missing, file => Path}, ?LOG_META),
            disabled;
        {error, Reason} ->
            erlang:error({badlan, {file, Path, consult_error(Reason)}})
    end;
load(#{} = Source) ->
    Defaults = maps:get(defaults, Source, []),
    #{
        file => undefined,
        globs => [],
        watch => false,
        sources => [],
        subnets => [expand(Defaults, maps:get(hosts, Source, []))]
    }.

%% Both a POSIX reason and the `{Line, Module, Term}' a parse error comes back as.
consult_error(Reason) ->
    unicode:characters_to_binary(file:format_error(Reason)).

-doc "The subnet every other one defaults to: the `defaults` and `hosts` blocks.".
-spec primary(lan()) -> config().
primary(#{subnets := [Primary | _]}) ->
    Primary.

-doc "Every subnet, the primary one first.".
-spec subnets(lan()) -> [config(), ...].
subnets(#{subnets := Subnets}) ->
    Subnets.

-doc "The subnet an address belongs to, used to place a relayed DHCP request.".
-spec subnet_for(ip(), lan()) -> undefined | config().
subnet_for(Ip, #{subnets := Subnets}) ->
    case [S || #{network := {Addr, Prefix}} = S <- Subnets, network_of(Ip, Prefix) =:= Addr] of
        [Subnet | _] -> Subnet;
        [] -> undefined
    end.

-doc "How often to look for changes on disk, in milliseconds, or `false`.".
-spec watch(lan()) -> false | pos_integer().
watch(#{watch := Watch}) ->
    Watch.

-doc "Whether any watched file has changed, been added or gone away.".
-spec changed(lan()) -> boolean().
changed(#{file := undefined}) ->
    false;
changed(#{file := Path, globs := Globs, sources := Sources}) ->
    [signature(F) || F <- [Path | included(Path, Globs)]] =/= Sources.

%% Subnets

%% The primary subnet keeps the plain `defaults' and `hosts' blocks, so a
%% single-network configuration reads exactly as it did before.
expand_subnets(Terms, Inline, DroppedIn) ->
    Defaults = Inline ++ get_value(defaults, Terms, []),
    Specs =
        [
            {
                subnet_name(get_value(name, Defaults, "primary")),
                Defaults,
                get_value(hosts, Terms, [])
            }
            | [
                {subnet_name(Name), Settings, get_value(hosts, Settings, [])}
             || {subnet, Name, Settings} <- Terms
            ]
        ],
    Names = [N || {N, _, _} <- Specs],
    length(lists:usort(Names)) =:= length(Names) orelse
        erlang:error({badlan, {subnet, Names, duplicate_subnet_name}}),
    Placed = place(DroppedIn, Specs),
    [
        expand(Name, Settings, Hosts ++ lists:reverse(maps:get(Name, Placed, [])))
     || {Name, Settings, Hosts} <- Specs
    ].

subnet_name(Name) ->
    to_label(Name).

%% A host from an include file belongs to the subnet holding its address; with
%% no match it lands in the primary one, which is where a plain LAN wants it.
place([], _) ->
    #{};
place(Hosts, [{Primary, _, _} | _] = Specs) ->
    Networks = [{N, declared_network(S)} || {N, S, _} <- Specs],
    Of = fun(Ip) ->
        case [N || {N, {Addr, Prefix}} <- Networks, network_of(Ip, Prefix) =:= Addr] of
            [Name | _] -> Name;
            [] -> Primary
        end
    end,
    lists:foldl(
        fun(Host, Acc) ->
            {Name, Ip, _, _} = host_parts(Host),
            Key = Of(ip(Ip, {host, Name})),
            maps:update_with(Key, fun(L) -> [Host | L] end, [Host], Acc)
        end,
        #{},
        Hosts
    ).

declared_network(Settings) ->
    case get_value(network, Settings, undefined) of
        undefined -> undefined;
        Spec -> network(Spec, [])
    end.

%% Include files

globs(Specs) ->
    [unicode:characters_to_list(G) || G <- ensure_list(Specs, include)].

included(Path, Globs) ->
    Dir = filename:dirname(Path),
    lists:usort([F || G <- Globs, F <- wildcard(G, Dir)]).

wildcard(Glob, Dir) ->
    case filename:pathtype(Glob) of
        relative -> [filename:join(Dir, F) || F <- filelib:wildcard(Glob, Dir)];
        _ -> filelib:wildcard(Glob)
    end.

hosts_of(File) ->
    case file:consult(File) of
        {ok, Terms} -> lists:append([dropped_in(T, File) || T <- Terms]);
        {error, Reason} -> erlang:error({badlan, {file, File, consult_error(Reason)}})
    end.

dropped_in({hosts, Hosts}, _) when is_list(Hosts) ->
    Hosts;
dropped_in({Key, _}, File) when Key =:= defaults; Key =:= include; Key =:= watch ->
    erlang:error({badlan, {file, File, {hosts_only_in, Key}}});
dropped_in({subnet, _, _}, File) ->
    erlang:error({badlan, {file, File, {hosts_only_in, subnet}}});
dropped_in(Host, _) when tuple_size(Host) >= 2, tuple_size(Host) =< 4 ->
    [Host];
dropped_in(Other, File) ->
    erlang:error({badlan, {file, File, {Other, not_a_host_tuple}}}).

signature(File) ->
    case file:read_file_info(File, [{time, posix}]) of
        {ok, #file_info{mtime = Mtime, size = Size}} -> {File, {Mtime, Size}};
        {error, Reason} -> {File, Reason}
    end.

watch_interval(false) -> false;
watch_interval(Ms) -> pos_int(watch, Ms).

-doc "Expand a `defaults` proplist and a `hosts` list into a full configuration.".
-spec expand([tuple()], [tuple()]) -> config().
expand(Defaults, HostTuples) ->
    expand(subnet_name(get_value(name, Defaults, "primary")), Defaults, HostTuples).

expand(Name, Defaults, HostTuples) ->
    Domain = to_fqdn(get_value(domain, Defaults, "lan")),
    Hosts0 = [host(H, Domain) || H <- HostTuples],
    Network = network(get_value(network, Defaults, undefined), Hosts0),
    {NetAddr, Prefix} = Network,
    Netmask = prefix_to_mask(Prefix),
    Router = router(get_value(router, Defaults, undefined), NetAddr, Prefix),
    Ttl = pos_int(ttl, get_value(ttl, Defaults, 3600)),
    Hosts = [H#{ttl := default_ttl(maps:get(ttl, H), Ttl)} || H <- Hosts0],
    Ns = nameservers(get_value(ns, Defaults, undefined), Hosts, Router, Domain),
    Dns = resolvers(get_value(dns, Defaults, undefined), Ns, Hosts, Router),
    #{
        name => Name,
        domain => Domain,
        network => Network,
        netmask => Netmask,
        broadcast => broadcast(NetAddr, Prefix),
        router => Router,
        dns => Dns,
        ttl => Ttl,
        ns => Ns,
        soa => soa(get_value(soa, Defaults, []), Ns, Domain, Ttl),
        hosts => Hosts,
        dhcp => dhcp(get_value(dhcp, Defaults, []), Hosts, Dns, Router),
        forwarders => forwarders(get_value(forwarders, Defaults, []))
    }.

%% Hosts

host(Tuple, Domain) ->
    {Name, Ip, Mac, Opts} = host_parts(Tuple),
    Label = to_label(Name),
    Fqdn = qualify(Label, Domain),
    #{
        name => Label,
        fqdn => Fqdn,
        ip => ip(Ip, {host, Name}),
        mac => mac(Mac, {host, Name}),
        aliases => [qualify(to_label(A), Domain) || A <- get_value(aliases, Opts, [])],
        ttl => get_value(ttl, Opts, undefined),
        dhcp => Mac =/= undefined andalso not get_value(no_dhcp, Opts, false),
        ptr => not get_value(no_ptr, Opts, false),
        dhcp_options => get_value(dhcp_options, Opts, [])
    }.

default_ttl(undefined, Ttl) -> Ttl;
default_ttl(Own, _) -> pos_int(ttl, Own).

host_parts({Name, Ip}) -> {Name, Ip, undefined, []};
host_parts({Name, Ip, Mac}) -> {Name, Ip, Mac, []};
host_parts({Name, Ip, Mac, Opts}) when is_list(Opts) -> {Name, Ip, Mac, Opts};
host_parts(Other) -> erlang:error({badlan, {host, Other, not_a_host_tuple}}).

-doc "Find the host a DHCP request belongs to by its hardware address.".
-spec host_by_mac(mac(), config()) -> undefined | host().
host_by_mac(Mac, #{hosts := Hosts}) ->
    case [H || #{mac := M, dhcp := true} = H <- Hosts, M =:= Mac] of
        [Host | _] -> Host;
        [] -> undefined
    end.

%% Network

network(undefined, []) ->
    erlang:error({badlan, {network, undefined, no_hosts_to_derive_from}});
network(undefined, [#{ip := Ip} | _]) ->
    %% Nothing declared: assume the usual home /24 around the first host.
    Derived = {mask_ip(Ip, prefix_to_mask(24)), 24},
    ?LOG_INFO(#{what => lan_network_derived, network => format_network(Derived)}, ?LOG_META),
    Derived;
network(Spec, _) ->
    {Addr, Prefix} = parse_network(Spec),
    {mask_ip(Addr, prefix_to_mask(Prefix)), Prefix}.

parse_network({Addr, Prefix}) when is_integer(Prefix) ->
    {ip(Addr, network), prefix(Prefix)};
parse_network(Spec) when is_list(Spec); is_binary(Spec) ->
    case string:split(unicode:characters_to_list(Spec), "/") of
        [Addr, Len] ->
            {ip(Addr, network), prefix(list_to_integer(string:trim(Len)))};
        _ ->
            erlang:error({badlan, {network, Spec, expected_address_slash_prefix}})
    end;
parse_network(Spec) ->
    erlang:error({badlan, {network, Spec, expected_address_slash_prefix}}).

%% Below /8 the reverse zone would cover most of the address space, which is
%% never what a LAN wants and would silently hijack lookups for it.
prefix(Prefix) when is_integer(Prefix), 8 =< Prefix, Prefix =< 32 ->
    Prefix;
prefix(Prefix) ->
    erlang:error({badlan, {network, Prefix, prefix_out_of_range}}).

-doc "The network an address belongs to, at the given prefix length.".
-spec network_of(ip(), 8..32) -> ip().
network_of(Ip, Prefix) ->
    mask_ip(Ip, prefix_to_mask(Prefix)).

prefix_to_mask(Prefix) ->
    int_to_ip(16#FFFFFFFF bxor (16#FFFFFFFF bsr Prefix)).

mask_ip(Ip, Mask) ->
    int_to_ip(ip_to_int(Ip) band ip_to_int(Mask)).

broadcast(NetAddr, Prefix) ->
    int_to_ip(ip_to_int(NetAddr) bor (16#FFFFFFFF bsr Prefix)).

router(undefined, _, 32) ->
    undefined;
router(undefined, NetAddr, _) ->
    int_to_ip(ip_to_int(NetAddr) + 1);
router(none, _, _) ->
    undefined;
router(Spec, _, _) ->
    ip(Spec, router).

%% The nameservers of the generated zones. Without an explicit list, prefer the
%% host sitting on the router address, since on a home LAN that is this machine.
nameservers(undefined, Hosts, Router, Domain) ->
    case [Fqdn || #{fqdn := Fqdn, ip := Ip} <- Hosts, Ip =:= Router] of
        [Fqdn | _] -> [Fqdn];
        [] -> [qualify(to_label(hd_name(Hosts, "ns")), Domain)]
    end;
nameservers(Names, _, _, Domain) ->
    [qualify(to_label(N), Domain) || N <- ensure_list(Names, ns)].

hd_name([#{name := Name} | _], _) -> Name;
hd_name([], Fallback) -> Fallback.

%% What DHCP clients are told to use as resolver: this server, identified by the
%% address of the first nameserver, and the router only as a last resort.
resolvers(undefined, [Ns | _], Hosts, Router) ->
    case [Ip || #{fqdn := Fqdn, ip := Ip} <- Hosts, Fqdn =:= Ns] of
        [Ip | _] -> [Ip];
        [] -> [R || R <- [Router], R =/= undefined]
    end;
resolvers(undefined, [], _, Router) ->
    [R || R <- [Router], R =/= undefined];
resolvers(Specs, _, _, _) ->
    [ip(S, dns) || S <- ensure_list(Specs, dns)].

forwarders(Specs) ->
    [forwarder(S) || S <- ensure_list(Specs, forwarders)].

forwarder({Addr, Port}) when is_integer(Port) ->
    {ip(Addr, forwarders), Port};
forwarder(Addr) ->
    {ip(Addr, forwarders), 53}.

%% SOA

soa(Opts, Ns, Domain, Ttl) ->
    Mname =
        case get_value(mname, Opts, undefined) of
            undefined -> primary_ns(Ns, Domain);
            Given -> qualify(to_label(Given), Domain)
        end,
    #{
        mname => Mname,
        rname => qualify(to_label(get_value(rname, Opts, "hostmaster")), Domain),
        serial => get_value(serial, Opts, default_serial()),
        refresh => pos_int(refresh, get_value(refresh, Opts, 86400)),
        retry => pos_int(retry, get_value(retry, Opts, 7200)),
        expire => pos_int(expire, get_value(expire, Opts, 1209600)),
        minimum => pos_int(minimum, get_value(minimum, Opts, Ttl))
    }.

primary_ns([Ns | _], _) -> Ns;
primary_ns([], Domain) -> Domain.

%% Seconds since 2000-01-01, so the serial grows on every reload and still fits
%% an uint32 for another century. Nothing here serves secondaries, but resolvers
%% and dig -t axfr do read it.
default_serial() ->
    erlang:system_time(second) - 946684800.

%% DHCP

dhcp(Opts, Hosts, Dns, Router) ->
    Pool = pool(get_value(pool, Opts, undefined)),
    HasStatic = lists:any(fun(#{dhcp := D}) -> D end, Hosts),
    LeaseTime = pos_int(lease_time, get_value(lease_time, Opts, 43200)),
    #{
        enabled => get_value(enabled, Opts, HasStatic orelse Pool =/= undefined),
        port => get_value(port, Opts, 67),
        %% The socket has to stay on the wildcard address to receive the limited
        %% broadcasts a client with no address sends; `interface' is the right
        %% knob on a box with several networks.
        bind => bind(get_value(bind, Opts, any)),
        interface => interface(get_value(interface, Opts, undefined)),
        server_id => server_id(get_value(server_id, Opts, undefined), Dns, Router),
        pool => Pool,
        lease_time => LeaseTime,
        renewal_time => get_value(renewal_time, Opts, LeaseTime div 2),
        rebinding_time => get_value(rebinding_time, Opts, LeaseTime * 7 div 8),
        %% Refusing to start the DNS server because port 67 is taken or needs
        %% root is the wrong trade: log it and keep serving DNS.
        on_bind_error => get_value(on_bind_error, Opts, log),
        options => get_value(options, Opts, [])
    }.

%% The address the server puts in option 54 and matches incoming requests
%% against: this machine, which on a home LAN is the resolver it advertises.
server_id(undefined, [Dns | _], _) -> Dns;
server_id(undefined, [], Router) -> Router;
server_id(Spec, _, _) -> ip(Spec, server_id).

interface(undefined) -> undefined;
interface(Name) -> unicode:characters_to_binary(Name).

pool(undefined) ->
    undefined;
pool(none) ->
    undefined;
pool({First, Last}) ->
    F = ip(First, pool),
    L = ip(Last, pool),
    ip_to_int(F) =< ip_to_int(L) orelse erlang:error({badlan, {pool, {First, Last}, reversed}}),
    {F, L};
pool(Spec) ->
    erlang:error({badlan, {pool, Spec, expected_first_last_tuple}}).

bind(any) -> any;
bind(Spec) -> ip(Spec, bind).

%% Scalar parsing

ip(Ip, _) when is_tuple(Ip), tuple_size(Ip) =:= 4 ->
    Ip;
ip(Ip, Where) when is_list(Ip); is_binary(Ip) ->
    case inet:parse_ipv4_address(unicode:characters_to_list(Ip)) of
        {ok, Parsed} -> Parsed;
        {error, _} -> erlang:error({badlan, {Where, Ip, invalid_ipv4_address}})
    end;
ip(Ip, Where) ->
    erlang:error({badlan, {Where, Ip, invalid_ipv4_address}}).

mac(undefined, _) ->
    undefined;
mac(Mac, _) when is_tuple(Mac), tuple_size(Mac) =:= 6 ->
    Mac;
mac(Mac, Where) when is_list(Mac); is_binary(Mac) ->
    Parts = string:lexemes(unicode:characters_to_list(Mac), ":-. "),
    Bytes = [byte_of(P, Mac, Where) || P <- Parts],
    case length(Bytes) of
        6 -> list_to_tuple(Bytes);
        _ -> erlang:error({badlan, {Where, Mac, invalid_mac_address}})
    end;
mac(Mac, Where) ->
    erlang:error({badlan, {Where, Mac, invalid_mac_address}}).

byte_of(Part, Mac, Where) ->
    try list_to_integer(Part, 16) of
        Byte when 0 =< Byte, Byte =< 255 -> Byte;
        _ -> erlang:error({badlan, {Where, Mac, invalid_mac_address}})
    catch
        error:badarg -> erlang:error({badlan, {Where, Mac, invalid_mac_address}})
    end.

pos_int(_, Value) when is_integer(Value), Value > 0 ->
    Value;
pos_int(Where, Value) ->
    erlang:error({badlan, {Where, Value, expected_positive_integer}}).

to_label(Name) when is_atom(Name) ->
    to_label(atom_to_list(Name));
to_label(Name) when is_list(Name); is_binary(Name) ->
    dns_domain:to_lower(unicode:characters_to_binary(Name));
to_label(Name) ->
    erlang:error({badlan, {name, Name, invalid_name}}).

%% A name written with a trailing dot is already absolute and is left alone.
qualify(Name, Domain) ->
    case binary:last(Name) of
        $. -> Name;
        _ -> <<Name/binary, $., Domain/binary>>
    end.

to_fqdn(Domain) ->
    qualify(to_label(Domain), ~"").

%% A single name written as a plain string is a list too, hence the head check.
ensure_list([], _) -> [];
ensure_list([H | _] = Value, _) when not is_integer(H) -> Value;
ensure_list(Value, _) -> [Value].

get_value(Key, Proplist, Default) when is_list(Proplist) ->
    case lists:keyfind(Key, 1, Proplist) of
        {Key, Value} ->
            Value;
        false ->
            case lists:member(Key, Proplist) of
                true -> true;
                false -> Default
            end
    end;
get_value(_, _, Default) ->
    Default.

%% Formatting, for logs and for the reverse zone names

-doc "Render an address the way it is written in the configuration file.".
-spec format_ip(ip()) -> binary().
format_ip(Ip) ->
    unicode:characters_to_binary(inet:ntoa(Ip)).

-doc "Render a hardware address as the usual colon-separated lowercase hex.".
-spec format_mac(mac()) -> binary().
format_mac(Mac) ->
    Hex = [io_lib:format("~2.16.0b", [B]) || B <- tuple_to_list(Mac)],
    unicode:characters_to_binary(lists:join($:, Hex)).

format_network({Addr, Prefix}) ->
    <<(format_ip(Addr))/binary, $/, (integer_to_binary(Prefix))/binary>>.

ip_to_int({A, B, C, D}) ->
    (A bsl 24) bor (B bsl 16) bor (C bsl 8) bor D.

int_to_ip(Int) ->
    {(Int bsr 24) band 255, (Int bsr 16) band 255, (Int bsr 8) band 255, Int band 255}.
