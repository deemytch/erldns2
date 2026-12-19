-module(erldns_lan_zones).
-moduledoc """
Turns the expanded LAN configuration into forward and reverse zones.

One forward zone is built for the configured domain and one reverse zone per
distinct network the hosts fall into, each with its own SOA and NS records.
Subnets sharing a domain are installed as one zone, keeping the apex of the
first one.

Zones loaded from the native configuration are never overwritten: where a name
and type already exists, the record generated from the short form is dropped and
the hand-written one kept, which is what makes the two forms usable together.
What a zone held before the first generated record went into it is remembered,
so a later reload can also drop hosts that have gone from the configuration
without touching anything hand-written.
""".

-include_lib("dns_erlang/include/dns.hrl").
-include_lib("kernel/include/logger.hrl").
-include_lib("erldns/include/erldns.hrl").

-export([build/1, build_all/1, install/1, forget/0]).

-define(LOG_META, #{domain => [erldns, lan]}).
-define(NATIVE, {?MODULE, native}).
-define(INSTALLED, {?MODULE, installed}).

-doc "Build the zones of one subnet, without installing them.".
-spec build(erldns_lan_config:config()) -> [{dns:dname(), [dns:rr()]}].
build(#{domain := Domain, hosts := Hosts} = Config) ->
    [{Domain, forward_zone(Config)} | reverse_zones(Hosts, Config)].

-doc "Build the zones of every subnet, those sharing a name merged into one.".
-spec build_all([erldns_lan_config:config()]) -> [{dns:dname(), [dns:rr()]}].
build_all(Subnets) ->
    Grouped = lists:foldl(
        fun({Name, Records}, Acc) ->
            maps:update_with(Name, fun(Rs) -> Rs ++ Records end, Records, Acc)
        end,
        #{},
        lists:append([build(S) || S <- Subnets])
    ),
    [{Name, apex_once(Records)} || Name := Records <- Grouped].

%% The apex belongs to the zone and not to a subnet, so of several SOA records
%% the one of the first subnet that named the zone is the one that stays.
apex_once(Records) ->
    {Soa, Rest} = lists:partition(fun(#dns_rr{type = T}) -> T =:= ?DNS_TYPE_SOA end, Records),
    lists:usort(lists:sublist(Soa, 1) ++ Rest).

-doc "Build the zones and put them in the zone cache, merging with what is already there.".
-spec install(disabled | erldns_lan_config:lan()) -> non_neg_integer().
install(disabled) ->
    lists:foreach(fun revert_zone/1, persistent_term:get(?INSTALLED, [])),
    _ = persistent_term:erase(?INSTALLED),
    0;
install(Lan) ->
    Zones = build_all(erldns_lan_config:subnets(Lan)),
    Names = [Name || {Name, _} <- Zones],
    lists:foreach(fun install_zone/1, Zones),
    %% A zone the configuration no longer describes goes back to whatever it held
    %% before, which for a generated one means it goes away.
    lists:foreach(fun revert_zone/1, persistent_term:get(?INSTALLED, []) -- Names),
    persistent_term:put(?INSTALLED, Names),
    ?LOG_INFO(#{what => lan_zones_installed, zones => Names}, ?LOG_META),
    length(Zones).

revert_zone(Name) ->
    case native(Name) of
        {[], _, _} ->
            ?LOG_INFO(#{what => lan_zone_removed, zone => Name}, ?LOG_META),
            erldns_zone_cache:delete_zone(Name);
        _ ->
            install_zone({Name, []})
    end.

-doc "Forget what the zones held natively, so the next install snapshots them again.".
-spec forget() -> ok.
forget() ->
    _ = persistent_term:erase(?NATIVE),
    _ = persistent_term:erase(?INSTALLED),
    ok.

install_zone({Name, Records}) ->
    {Native, Keysets, ZoneOpts} = native(Name),
    Taken = sets:from_list([key(R) || R <- Native], [{version, 2}]),
    Added = [R || R <- Records, not sets:is_element(key(R), Taken)],
    ?LOG_INFO(
        #{what => lan_zone_installed, zone => Name, kept => length(Native), added => length(Added)},
        ?LOG_META
    ),
    Merged = lists:usort(Native ++ Added),
    Rebuilt = erldns_zones:build_zone(Name, version(Merged), Merged, Keysets),
    %% `build_zone/4' leaves the options at their default, so the ones the native
    %% zone was loaded with are put back rather than dropped.
    erldns_zone_cache:put_zone(Rebuilt#zone{opts = ZoneOpts}).

%% The zone as it was before the first generated record went into it. Taken once
%% and kept, so that a reload merges against the hand-written records and not
%% against what the previous reload generated, which would never go away again.
native(Name) ->
    Snapshots = persistent_term:get(?NATIVE, #{}),
    case Snapshots of
        #{Name := Snapshot} ->
            Snapshot;
        #{} ->
            Snapshot = snapshot(Name),
            persistent_term:put(?NATIVE, Snapshots#{Name => Snapshot}),
            Snapshot
    end.

snapshot(Name) ->
    case erldns_zone_cache:lookup_zone(Name) of
        zone_not_found ->
            {[], [], #{}};
        #zone{keysets = Keysets, opts = ZoneOpts} = Zone ->
            {erldns_zone_cache:get_zone_records(Zone), Keysets, ZoneOpts}
    end.

%% What a record occupies in the zone. Compared on split labels rather than on the
%% name as written, since a zone file says `nas.home.lan' where this module says
%% `nas.home.lan.' and they are the same node.
key(#dns_rr{name = Name, type = Type}) ->
    {dns_domain:split(dns_domain:to_lower(Name)), Type}.

%% Forward zone

forward_zone(#{domain := Domain, hosts := Hosts} = Config) ->
    InZone = [H || H <- Hosts, in_zone(maps:get(fqdn, H), Domain)],
    lists:usort(apex(Domain, Config) ++ lists:flatmap(fun host_records/1, InZone)).

host_records(#{fqdn := Fqdn, ip := Ip, aliases := Aliases, ttl := Ttl}) ->
    [rr(Fqdn, ?DNS_TYPE_A, Ttl, #dns_rrdata_a{ip = Ip})] ++
        [rr(A, ?DNS_TYPE_CNAME, Ttl, #dns_rrdata_cname{dname = Fqdn}) || A <- Aliases].

%% Reverse zones

reverse_zones(Hosts, #{network := {_, Prefix}} = Config) ->
    Octets = max(1, min(3, Prefix div 8)),
    Grouped = lists:foldl(
        fun(Host, Acc) ->
            case Host of
                #{ptr := true, ip := Ip, fqdn := Fqdn, ttl := Ttl} ->
                    Zone = reverse_name(Ip, Octets),
                    Ptr = rr(ptr_name(Ip), ?DNS_TYPE_PTR, Ttl, #dns_rrdata_ptr{dname = Fqdn}),
                    maps:update_with(Zone, fun(Rs) -> [Ptr | Rs] end, [Ptr], Acc);
                #{} ->
                    Acc
            end
        end,
        #{},
        Hosts
    ),
    [{Zone, lists:usort(apex(Zone, Config) ++ Ptrs)} || Zone := Ptrs <- Grouped].

%% "192.168.1.0/24" -> <<"1.168.192.in-addr.arpa.">>
reverse_name(Ip, Octets) ->
    Labels = lists:reverse(lists:sublist(tuple_to_list(Ip), Octets)),
    arpa(Labels).

ptr_name({A, B, C, D}) ->
    arpa([D, C, B, A]).

arpa(Octets) ->
    Joined = lists:join($., [integer_to_binary(O) || O <- Octets]),
    unicode:characters_to_binary([Joined, ".in-addr.arpa."]).

%% Apex records, shared by the forward and the reverse zones

apex(Zone, #{ttl := Ttl, ns := Ns, soa := Soa}) ->
    #{
        mname := Mname,
        rname := Rname,
        serial := Serial,
        refresh := Refresh,
        retry := Retry,
        expire := Expire,
        minimum := Minimum
    } = Soa,
    Data = #dns_rrdata_soa{
        mname = Mname,
        rname = Rname,
        serial = Serial,
        refresh = Refresh,
        retry = Retry,
        expire = Expire,
        minimum = Minimum
    },
    [rr(Zone, ?DNS_TYPE_SOA, Ttl, Data)] ++
        [rr(Zone, ?DNS_TYPE_NS, Ttl, #dns_rrdata_ns{dname = N}) || N <- Ns].

rr(Name, Type, Ttl, Data) ->
    #dns_rr{name = Name, type = Type, class = ?DNS_CLASS_IN, ttl = Ttl, data = Data}.

in_zone(Fqdn, Domain) ->
    Size = byte_size(Domain),
    case byte_size(Fqdn) of
        Size ->
            Fqdn =:= Domain;
        Len when Len > Size ->
            binary:part(Fqdn, Len - Size, Size) =:= Domain andalso
                binary:at(Fqdn, Len - Size - 1) =:= $.;
        _ ->
            false
    end.

%% A digest of the content, so the admin API and AXFR report a new version
%% whenever anything in the generated zone changes.
version(Records) ->
    Digest = crypto:hash(sha256, term_to_binary(lists:usort(Records))),
    binary:encode_hex(Digest, lowercase).
