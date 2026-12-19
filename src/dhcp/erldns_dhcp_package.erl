-module(erldns_dhcp_package).
-moduledoc """
BOOTP/DHCP packet codec, RFC 2131 and RFC 2132.

Derived from `dhcp_package` in [project-fifo/dhcp](https://github.com/project-fifo/dhcp),
whose option table is the substantial part and is kept as it was. Decoding no
longer raises on a malformed datagram, the DHCPNAK message type is spelled the
same everywhere, and replies are built with `reply_to/1` so the fields RFC 2131
requires to be echoed actually are. See `UPSTREAM-BUGS.md`.
""".

-include_lib("kernel/include/logger.hrl").
-include_lib("erldns/include/erldns_dhcp.hrl").

-export([decode/1, encode/1, reply_to/1, reply_destination/1]).
-export([get_option/2, get_option/3, set_option/2, set_options/2]).
-export([ip_to_int/1, int_to_ip/1, mac_to_binary/1]).

-export_type([package/0, op/0, htype/0, int32/0, short/0, flags/0]).
-export_type([option/0, message_type/0, ip/0, mac/0]).

-define(LOG_META, #{domain => [erldns, dhcp]}).
-define(MAGIC_COOKIE, 99, 130, 83, 99).
%% RFC 951: a BOOTP message is 300 bytes; relays and a few clients drop shorter ones.
-define(MIN_PACKET, 300).

%% The record lives in the header, its field types here, so that the header
%% carries no types of its own and every module including it sees the same ones.
-type package() :: #dhcp_package{}.
-type op() :: request | reply.
-type htype() :: ethernet | ieee802 | atom().
-type int32() :: 0..16#FFFFFFFF.
-type short() :: 0..16#FFFF.
-type flags() :: [broadcast].
-type ip() :: int32().
-type mac() :: {byte(), byte(), byte(), byte(), byte(), byte()}.
-type option() :: {atom(), dynamic()}.
-type message_type() ::
    discover | offer | request | decline | ack | nak | release | inform | force_renew.

-doc "Decode a datagram. Never raises: a malformed packet is an error, not a crash.".
-spec decode(binary()) -> {ok, package()} | {error, term()}.
decode(Bin) ->
    try
        do_decode(Bin)
    catch
        Class:Reason ->
            {error, {malformed, Class, Reason}}
    end.

do_decode(
    <<Op:8, HType:8, HLen:8, Hops:8, XId:32, Secs:16, Flags:2/binary, CiAddr:32, YiAddr:32,
        SiAddr:32, GiAddr:32, ChAddr:16/binary, SName:64/binary, File:128/binary, Options/binary>>
) ->
    case decode_options(Options) of
        {error, Reason} ->
            {error, Reason};
        Decoded ->
            case lists:keyfind(message_type, 1, Decoded) of
                {message_type, MT} ->
                    {ok, #dhcp_package{
                        op = op(decode, Op),
                        htype = htype(decode, HType),
                        hlen = HLen,
                        hops = Hops,
                        xid = XId,
                        secs = Secs,
                        flags = decode_flags(Flags),
                        ciaddr = CiAddr,
                        yiaddr = YiAddr,
                        siaddr = SiAddr,
                        giaddr = GiAddr,
                        chaddr = decode_mac(ChAddr),
                        sname = decode_string(SName),
                        file = decode_string(File),
                        options = Decoded,
                        message_type = MT
                    }};
                false ->
                    {error, no_message_type}
            end
    end;
do_decode(_) ->
    {error, too_short}.

-doc "Encode a packet, padded to the minimum BOOTP length.".
-spec encode(package()) -> binary().
encode(#dhcp_package{
    op = Op,
    htype = HType,
    hlen = HLen,
    hops = Hops,
    xid = XId,
    secs = Secs,
    flags = Flags,
    ciaddr = CiAddr,
    yiaddr = YiAddr,
    siaddr = SiAddr,
    giaddr = GiAddr,
    chaddr = ChAddr,
    sname = SName,
    file = File,
    options = Options,
    message_type = MT
}) ->
    WithType = lists:keystore(message_type, 1, Options, {message_type, MT}),
    Bin =
        <<
            (op(encode, Op)):8,
            (htype(encode, HType)):8,
            HLen:8,
            Hops:8,
            XId:32,
            Secs:16,
            (encode_flags(Flags))/binary,
            CiAddr:32,
            YiAddr:32,
            SiAddr:32,
            GiAddr:32,
            (mac_to_binary(ChAddr))/binary,
            (encode_string(SName, 64))/binary,
            (encode_string(File, 128))/binary,
            (encode_options(WithType))/binary
        >>,
    pad(Bin).

pad(Bin) when byte_size(Bin) >= ?MIN_PACKET ->
    Bin;
pad(Bin) ->
    <<Bin/binary, 0:((?MIN_PACKET - byte_size(Bin)) * 8)>>.

-doc """
Start a reply to a request.

RFC 2131 §4.3.1 requires the transaction id, hardware address and relay address to
be copied from the request, and §4.1 requires the BROADCAST flag to be echoed: it
is how a client that has no address configured yet says it cannot receive a
unicast reply.
""".
-spec reply_to(package()) -> package().
reply_to(#dhcp_package{} = Request) ->
    #dhcp_package{
        op = reply,
        htype = Request#dhcp_package.htype,
        hlen = Request#dhcp_package.hlen,
        xid = Request#dhcp_package.xid,
        flags = Request#dhcp_package.flags,
        ciaddr = Request#dhcp_package.ciaddr,
        giaddr = Request#dhcp_package.giaddr,
        chaddr = Request#dhcp_package.chaddr,
        message_type = undefined
    }.

-doc """
Where a reply goes, following RFC 2131 §4.1.

A DHCPNAK always goes to the broadcast address: the client's notion of its own
address is exactly what is being rejected. Everything else is broadcast too
unless the client already has a working address to receive on.
""".
-spec reply_destination(package()) -> {inet:ip4_address(), inet:port_number()}.
reply_destination(#dhcp_package{giaddr = GiAddr}) when GiAddr =/= 0 ->
    {int_to_ip(GiAddr), 67};
reply_destination(#dhcp_package{message_type = nak}) ->
    {{255, 255, 255, 255}, 68};
reply_destination(#dhcp_package{flags = [broadcast | _]}) ->
    {{255, 255, 255, 255}, 68};
reply_destination(#dhcp_package{ciaddr = CiAddr}) when CiAddr =/= 0 ->
    {int_to_ip(CiAddr), 68};
reply_destination(#dhcp_package{}) ->
    %% The client has no address yet and we cannot seed the host's ARP table from
    %% here, so the offer has to go out as a broadcast.
    {{255, 255, 255, 255}, 68}.

-doc "Read an option, or `undefined`.".
-spec get_option(atom(), package()) -> undefined | dynamic().
get_option(Key, Package) ->
    get_option(Key, undefined, Package).

-doc "Read an option, or the given default.".
-spec get_option(atom(), Default, package()) -> Default | dynamic().
get_option(Key, Default, #dhcp_package{options = Options}) ->
    case lists:keyfind(Key, 1, Options) of
        {Key, Value} -> Value;
        false -> Default
    end.

-doc "Set one option, replacing any previous value.".
-spec set_option(option(), package()) -> package().
set_option({Key, _} = Option, #dhcp_package{options = Options} = Package) ->
    Package#dhcp_package{options = lists:keystore(Key, 1, Options, Option)}.

-doc "Set several options, in order.".
-spec set_options([option()], package()) -> package().
set_options(Options, Package) ->
    lists:foldl(fun set_option/2, Package, Options).

-doc "Pack an address into the 32-bit form used on the wire.".
-spec ip_to_int(inet:ip4_address()) -> ip().
ip_to_int({A, B, C, D}) ->
    (A bsl 24) bor (B bsl 16) bor (C bsl 8) bor D.

-doc "Unpack a wire address into the usual tuple.".
-spec int_to_ip(ip()) -> inet:ip4_address().
int_to_ip(Int) ->
    {(Int bsr 24) band 255, (Int bsr 16) band 255, (Int bsr 8) band 255, Int band 255}.

-doc "The 16-byte `chaddr` field holding a 6-byte hardware address.".
-spec mac_to_binary(mac()) -> binary().
mac_to_binary({A, B, C, D, E, F}) ->
    <<A:8, B:8, C:8, D:8, E:8, F:8, 0:80>>.

%% Scalars

decode_flags(<<1:1, _:15>>) -> [broadcast];
decode_flags(<<0:1, _:15>>) -> [].

encode_flags([broadcast | _]) -> <<1:1, 0:15>>;
encode_flags([]) -> <<0:16>>.

%% Only the ethernet-sized prefix is read; nothing here serves other link types.
decode_mac(<<A:8, B:8, C:8, D:8, E:8, F:8, _/binary>>) ->
    {A, B, C, D, E, F}.

decode_string(Bin) ->
    [Str | _] = binary:split(Bin, <<0>>),
    Str.

%% Upstream had no clause for a string exactly filling the field, which crashed
%% the encoder on a 64-byte sname.
encode_string(Bin, Max) when byte_size(Bin) >= Max ->
    <<(binary:part(Bin, 0, Max - 1))/binary, 0:8>>;
encode_string(Bin, Max) ->
    <<Bin/binary, 0:((Max - byte_size(Bin)) * 8)>>.

%% Options

decode_options(<<?MAGIC_COOKIE, Opts/binary>>) ->
    lists:sort(decode_options(Opts, []));
decode_options(_) ->
    {error, no_magic_cookie}.

decode_options(<<0:8, R/binary>>, Opts) ->
    decode_options(R, Opts);
decode_options(<<255:8, _/binary>>, Opts) ->
    Opts;
decode_options(~"", Opts) ->
    Opts;
decode_options(<<Code:8, R/binary>>, Opts) ->
    case option_by_code(Code) of
        {Name, Code, Type} ->
            {Value, Rest} = decode_type(Type, R),
            decode_options(Rest, [{Name, Value} | Opts]);
        false ->
            <<L:8, _:L/binary, Rest/binary>> = R,
            decode_options(Rest, Opts)
    end.

encode_options(Opts) ->
    Content = <<<<(encode_option(Opt))/binary>> || Opt <- Opts>>,
    <<?MAGIC_COOKIE, Content/binary, 255:8>>.

encode_option({Key, Value}) ->
    case option_by_name(Key) of
        {Key, Code, Type} ->
            <<Code:8, (encode_type(Type, Value))/binary>>;
        false ->
            ?LOG_WARNING(#{what => unsupported_dhcp_option, option => Key}, ?LOG_META),
            ~""
    end.

decode_type(integer, <<L:8, I:L/integer-unit:8, R/binary>>) when L >= 1 ->
    {I, R};
decode_type(octets, <<L:8, I:L/binary, R/binary>>) ->
    {I, R};
decode_type(ipaddr, <<4:8, IP:32, R/binary>>) ->
    {IP, R};
decode_type(ipaddrs, <<L:8, IPs:L/binary, R/binary>>) when L >= 4, L rem 4 =:= 0 ->
    {[IP || <<IP:32>> <= IPs], R};
decode_type(byte, <<1:8, B:8, R/binary>>) ->
    {B, R};
decode_type(bytes, <<L:8, Bs:L/binary, R/binary>>) ->
    {[B || <<B:8>> <= Bs], R};
decode_type(short, <<2:8, S:16, R/binary>>) ->
    {S, R};
decode_type(shorts, <<L:8, Ss:L/binary, R/binary>>) when L >= 2, L rem 2 =:= 0 ->
    {[S || <<S:16>> <= Ss], R};
decode_type(string, <<L:8, S:L/binary, R/binary>>) ->
    {S, R};
decode_type(message_type, <<1:8, T:8, R/binary>>) ->
    {message_type(decode, T), R}.

encode_type(octets, B) when is_binary(B), byte_size(B) =< 255 ->
    <<(byte_size(B)):8, B/binary>>;
encode_type(ipaddr, IP) when is_integer(IP) ->
    <<4:8, IP:32>>;
encode_type(integer, I) when is_integer(I) ->
    <<4:8, I:32>>;
encode_type(ipaddrs, IPs) when is_list(IPs), IPs =/= [], length(IPs) * 4 =< 255 ->
    <<(length(IPs) * 4):8, <<<<IP:32>> || IP <- IPs>>/binary>>;
encode_type(byte, B) when is_integer(B) ->
    <<1:8, B:8>>;
encode_type(bytes, Bs) when is_list(Bs), Bs =/= [], length(Bs) =< 255 ->
    <<(length(Bs)):8, <<<<B:8>> || B <- Bs>>/binary>>;
encode_type(short, S) when is_integer(S) ->
    <<2:8, S:16>>;
encode_type(shorts, Ss) when is_list(Ss), Ss =/= [], length(Ss) * 2 =< 255 ->
    <<(length(Ss) * 2):8, <<<<S:16>> || S <- Ss>>/binary>>;
encode_type(string, S) when is_binary(S), byte_size(S) =< 255 ->
    <<(byte_size(S)):8, S/binary>>;
encode_type(message_type, Type) when is_atom(Type) ->
    <<1:8, (message_type(encode, Type)):8>>.

% Wire tables

op(decode, 1) -> request;
op(decode, 2) -> reply;
op(encode, request) -> 1;
op(encode, reply) -> 2.

% Upstream spelled DHCPNAK `nck' here and then wrote `nack' in the clause heads
% meant to match it, so no DHCPNAK ever validated or went out. One spelling.
message_type(decode, 1) -> discover;
message_type(decode, 2) -> offer;
message_type(decode, 3) -> request;
message_type(decode, 4) -> decline;
message_type(decode, 5) -> ack;
message_type(decode, 6) -> nak;
message_type(decode, 7) -> release;
message_type(decode, 8) -> inform;
message_type(decode, 9) -> force_renew;
message_type(decode, Id) -> Id;
message_type(encode, discover) -> 1;
message_type(encode, offer) -> 2;
message_type(encode, request) -> 3;
message_type(encode, decline) -> 4;
message_type(encode, ack) -> 5;
message_type(encode, nak) -> 6;
message_type(encode, release) -> 7;
message_type(encode, inform) -> 8;
message_type(encode, force_renew) -> 9.

% Only the two link types anything here will ever see get a name; the rest pass
% through as their number rather than crashing the decoder, which is what
% upstream's complete-but-total table did.
htype(decode, 1) -> ethernet;
htype(decode, 6) -> ieee802;
htype(decode, Id) -> Id;
htype(encode, ethernet) -> 1;
htype(encode, ieee802) -> 6;
htype(encode, Id) when is_integer(Id) -> Id.

% Option name, code and wire type, RFC 2132 and the IANA registry. This table is
% the substantial part of project-fifo/dhcp and is kept as it was.
-spec options() -> [{atom(), byte(), atom()}].
options() ->
    [
        {pad, 0, octets},
        {subnet_mask, 1, ipaddr},
        {time_offset, 2, integer},
        {router_address, 3, ipaddrs},
        {time_server, 4, ipaddrs},
        {ien_116_name_server, 5, ipaddrs},
        {domain_name_server, 6, ipaddrs},
        {log_server, 7, ipaddrs},
        {quotes_server, 8, ipaddrs},
        {lpr_server, 9, ipaddrs},
        {impress_server, 10, ipaddrs},
        {rlp_server, 11, ipaddrs},
        {hostname, 12, string},
        {boot_file_size, 13, short},
        {merit_dump_file, 14, octets},
        {domain_name, 15, string},
        {swap_server, 16, ipaddr},
        {root_path, 17, string},
        {bootp_extensions_path, 18, string},
        {ip_forward_enable, 19, byte},
        {source_route_enable, 20, byte},
        {policy_filter, 21, octets},
        {max_datagram_reassembly_sz, 22, short},
        {default_ip_ttl, 23, octets},
        {path_mtu_aging_timeout, 24, integer},
        {path_mtu_plateau_table, 25, shorts},
        {interface_mtu_size, 26, short},
        {all_subnets_are_local, 27, byte},
        {broadcast_address, 28, ipaddr},
        {perform_mask_discovery, 29, byte},
        {provide_mask_to_others, 30, byte},
        {perform_router_discovery, 31, byte},
        {router_solicitation_address, 32, ipaddr},
        {static_routes, 33, ipaddrs},
        {trailer_encapsulation, 34, byte},
        {arp_cache_timeout, 35, integer},
        {ethernet_encapsulation, 36, byte},
        {default_tcp_ttl, 37, byte},
        {keep_alive_interval, 38, integer},
        {keep_alive_garbage, 39, byte},
        {nis_domain_name, 40, string},
        {nis_servers, 41, ipaddrs},
        {ntp_servers, 42, ipaddrs},
        {vendor, 43, octets},
        {netbios_name_servers, 44, ipaddrs},
        {netbios_dgm_dist_servers, 45, ipaddrs},
        {netbios_node_type, 46, byte},
        {netbios, 47, octets},
        {x_window_font_server, 48, ipaddrs},
        {x_window_display_mgr, 49, ipaddrs},
        {requested_ip_address, 50, ipaddr},
        {ip_address_lease_time, 51, integer},
        {overload, 52, byte},
        {message_type, 53, message_type},
        {dhcp_server_identifier, 54, ipaddr},
        {parameter_request_list, 55, bytes},
        {dhcp_error_message, 56, octets},
        {dhcp_maximum_msg_size, 57, short},
        {renewal_time, 58, integer},
        {rebinding_time, 59, integer},
        {vendor_class_identifier, 60, string},
        {client_identifier, 61, octets},
        {netware_domain_name, 62, octets},
        {netware_sub_options, 63, octets},
        {nis_client_domain_name, 64, octets},
        {nis_server_address, 65, ipaddr},
        {tftp_server_name, 66, string},
        {boot_file_name, 67, string},
        {home_agent_address, 68, octets},
        {smtp_server_address, 69, ipaddrs},
        {pop3_server_address, 70, ipaddrs},
        {nntp_server_address, 71, ipaddrs},
        {www_server_address, 72, ipaddrs},
        {finger_server_address, 73, ipaddrs},
        {irc_server_address, 74, ipaddrs},
        {streettalk_server_address, 75, ipaddrs},
        {stda_server_address, 76, ipaddrs},
        {user_class, 77, octets},
        {directory_agent, 78, octets},
        {service_scope, 79, octets},
        {rapid_commit, 80, octets},
        {client_fqdn, 81, string},
        {relay_agent_information, 82, octets},
        {isns, 83, octets},
        {nds_servers, 85, octets},
        {nds_tree_name, 86, octets},
        {nds_context, 87, octets},
        {authentication, 90, octets},
        {client_last_txn_time, 91, octets},
        {associated_ip, 92, octets},
        {client_system, 93, octets},
        {client_ndi, 94, octets},
        {ldap, 95, octets},
        {uuid_guid, 97, octets},
        {user_auth, 98, octets},
        {netinfo_address, 112, octets},
        {netinfo_tag, 113, octets},
        {url, 114, octets},
        {auto_config, 116, byte},
        {name_service_search, 117, octets},
        {subnet_selection_option, 118, octets},
        {domain_search, 119, octets},
        {sip_servers_dhcp_option, 120, octets},
        {classless_static_route, 121, octets},
        {ccc, 122, octets},
        {geoconf_option, 123, octets},
        {v_i_vendor_class, 124, octets},
        {v_i_vendor_specific, 125, octets},
        {etherboot, 128, octets},
        {call_server_ip_address, 129, octets},
        {ethernet_interface, 130, octets},
        {remote_stats_svr_ip_address, 131, octets},
        {ieee_802_1q_l2_priority, 132, octets},
        {ieee_802_1p_vlan_id, 133, octets},
        {diffserv_code_point, 134, octets},
        {http_proxy, 135, octets},
        {cisco_tftp_server_ip_addresses, 150, ipaddrs},
        {end_of_options, 255, byte}
    ].

option_by_code(Code) ->
    lists:keyfind(Code, 2, options()).

option_by_name(Name) ->
    lists:keyfind(Name, 1, options()).
