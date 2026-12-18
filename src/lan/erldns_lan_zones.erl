-module(erldns_lan_zones).
-moduledoc """
Turns the expanded LAN configuration into forward and reverse zones.

One forward zone is built for the configured domain and one reverse zone per
distinct network the hosts fall into, each with its own SOA and NS records.

Zones loaded from the native configuration are never overwritten: where a name
and type already exists, the record generated from the short form is dropped and
the hand-written one kept, which is what makes the two forms usable together.
""".

-include_lib("dns_erlang/include/dns.hrl").
-include_lib("kernel/include/logger.hrl").
-include_lib("erldns/include/erldns.hrl").

-export([build/1, install/1]).

-define(LOG_META, #{domain => [erldns, lan]}).

-doc "Build the zones described by a LAN configuration, without installing them.".
-spec build(erldns_lan_config:config()) -> [{dns:dname(), [dns:rr()]}].
build(#{domain := Domain, hosts := Hosts} = Config) ->
    [{Domain, forward_zone(Config)} | reverse_zones(Hosts, Config)].

-doc "Build the zones and put them in the zone cache, merging with what is already there.".
-spec install(disabled | erldns_lan_config:config()) -> non_neg_integer().
install(disabled) ->
    0;
install(Config) ->
    Zones = build(Config),
    lists:foreach(fun install_zone/1, Zones),
    ?LOG_INFO(
        #{what => lan_zones_installed, zones => [Name || {Name, _} <- Zones]},
        ?LOG_META
    ),
    length(Zones).

install_zone({Name, Records}) ->
    case erldns_zone_cache:lookup_zone(Name) of
        zone_not_found ->
            erldns_zone_cache:put_zone({Name, version(Records), Records});
        #zone{keysets = Keysets, opts = ZoneOpts} = Zone ->
            Existing = erldns_zone_cache:get_zone_records(Zone),
            Taken = sets:from_list([key(R) || R <- Existing], [{version, 2}]),
            Added = [R || R <- Records, not sets:is_element(key(R), Taken)],
            ?LOG_INFO(
                #{
                    what => lan_zone_merged_into_native,
                    zone => Name,
                    kept => length(Existing),
                    added => length(Added)
                },
                ?LOG_META
            ),
            Merged = lists:usort(Existing ++ Added),
            Rebuilt = erldns_zones:build_zone(Name, version(Merged), Merged, Keysets),
            %% `build_zone/4' leaves the options at their default, so the ones the
            %% native zone was loaded with are put back rather than dropped.
            erldns_zone_cache:put_zone(Rebuilt#zone{opts = ZoneOpts})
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
