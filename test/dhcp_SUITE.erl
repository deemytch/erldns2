-module(dhcp_SUITE).
-compile([export_all, nowarn_export_all]).

-behaviour(ct_suite).

-include_lib("stdlib/include/assert.hrl").
-include_lib("erldns/include/erldns_dhcp.hrl").

-define(KNOWN_MAC, {16#52, 16#54, 0, 16#aa, 16#bb, 2}).
-define(UNKNOWN_MAC, {16#52, 16#54, 0, 16#ff, 16#ff, 16#ff}).
-define(VM_MAC, {16#52, 16#54, 0, 16#cc, 16#dd, 1}).
-define(SERVER_ID, {192, 168, 1, 1}).
%% The relay agent of the test, which is also the address its subnet is reached
%% at: a reply to a relayed request goes to giaddr:67, so for the exchange to be
%% observable here that address has to be one this node can bind.
-define(RELAY, {127, 0, 0, 2}).

-spec all() -> [ct_suite:ct_test_def()].
all() ->
    [{group, package}, {group, leases}, {group, server}].

-spec groups() -> [ct_suite:ct_group_def()].
groups() ->
    [
        {package, [parallel], [
            decode_encode_roundtrip,
            malformed_packets_are_errors,
            reply_echoes_what_it_must,
            nak_is_broadcast,
            long_strings_do_not_crash_the_encoder
        ]},
        {leases, [parallel], [
            allocation_is_sticky,
            reserved_addresses_are_skipped,
            requested_address_is_honoured,
            pool_can_run_out,
            leases_expire,
            declined_addresses_are_held_back
        ]},
        {server, [], [
            static_binding_is_offered,
            pool_serves_unknown_clients,
            request_for_the_wrong_address_is_naked,
            inform_gets_options_without_a_lease,
            relayed_request_uses_its_own_subnet
        ]}
    ].

init_per_group(server, Config) ->
    File = lan_file(Config),
    case can_bind() of
        false ->
            {skip, "binding port 67 needs privileges"};
        true ->
            app_helper:start_per_suite(Config, [
                {erldns, [
                    {autostart_listeners, false},
                    {zones, #{}},
                    {lan, #{file => File}}
                ]}
            ])
    end;
init_per_group(_, Config) ->
    Config.

end_per_group(server, Config) ->
    app_helper:stop(Config);
end_per_group(_, _) ->
    ok.

%% Packet codec

decode_encode_roundtrip(_) ->
    {ok, Decoded} = erldns_dhcp_package:decode(discover_packet()),
    ?assertEqual(discover, Decoded#dhcp_package.message_type),
    ?assertEqual({16, 154, 221, 112, 125, 122}, Decoded#dhcp_package.chaddr),
    ?assertEqual(~"Schroedinger", erldns_dhcp_package:get_option(hostname, Decoded)),
    Encoded = erldns_dhcp_package:encode(Decoded),
    %% RFC 951 minimum, so relays and older clients accept it.
    ?assert(byte_size(Encoded) >= 300),
    ?assertEqual({ok, Decoded}, erldns_dhcp_package:decode(Encoded)).

%% Upstream let these crash the process owning the socket.
malformed_packets_are_errors(_) ->
    ?assertEqual({error, too_short}, erldns_dhcp_package:decode(<<1, 2, 3>>)),
    ?assertEqual({error, no_magic_cookie}, erldns_dhcp_package:decode(<<0:(240 * 8)>>)),
    ?assertMatch({error, no_message_type}, erldns_dhcp_package:decode(header(<<>>))),
    ?assertMatch(
        {error, {malformed, _, _}},
        %% An option claiming 200 bytes of payload with two present.
        erldns_dhcp_package:decode(header(<<53, 1, 1, 6, 200, 1, 2>>))
    ).

reply_echoes_what_it_must(_) ->
    {ok, Request0} = erldns_dhcp_package:decode(discover_packet()),
    Request = Request0#dhcp_package{flags = [broadcast], giaddr = 16#0A000001},
    Reply = erldns_dhcp_package:reply_to(Request),
    ?assertEqual(reply, Reply#dhcp_package.op),
    ?assertEqual(Request#dhcp_package.xid, Reply#dhcp_package.xid),
    ?assertEqual(Request#dhcp_package.chaddr, Reply#dhcp_package.chaddr),
    ?assertEqual(Request#dhcp_package.giaddr, Reply#dhcp_package.giaddr),
    %% Upstream's clone/1 dropped this, so a client that cannot receive a unicast
    %% was answered with one anyway.
    ?assertEqual([broadcast], Reply#dhcp_package.flags).

nak_is_broadcast(_) ->
    Bound = #dhcp_package{message_type = nak, ciaddr = 16#C0A80105},
    ?assertEqual({{255, 255, 255, 255}, 68}, erldns_dhcp_package:reply_destination(Bound)),
    Ack = #dhcp_package{message_type = ack, ciaddr = 16#C0A80105},
    ?assertEqual({{192, 168, 1, 5}, 68}, erldns_dhcp_package:reply_destination(Ack)),
    Relayed = #dhcp_package{message_type = ack, giaddr = 16#C0A80101},
    ?assertEqual({{192, 168, 1, 1}, 67}, erldns_dhcp_package:reply_destination(Relayed)).

long_strings_do_not_crash_the_encoder(_) ->
    Packet = #dhcp_package{message_type = ack, sname = binary:copy(<<$x>>, 64)},
    ?assert(is_binary(erldns_dhcp_package:encode(Packet))).

%% Leases

allocation_is_sticky(_) ->
    Ctx = context(),
    {ok, Ip, T1} = erldns_dhcp_leases:offer(?UNKNOWN_MAC, undefined, Ctx, erldns_dhcp_leases:new()),
    {ok, Ip, _} = erldns_dhcp_leases:offer(?UNKNOWN_MAC, undefined, Ctx, T1),
    T2 = erldns_dhcp_leases:commit(?UNKNOWN_MAC, Ip, Ctx, T1),
    ?assertMatch(#{ip := Ip, state := bound}, erldns_dhcp_leases:find(?UNKNOWN_MAC, T2)),
    %% A different client is given a different address.
    {ok, Other, _} = erldns_dhcp_leases:offer({1, 1, 1, 1, 1, 1}, undefined, Ctx, T2),
    ?assertNotEqual(Ip, Other).

reserved_addresses_are_skipped(_) ->
    Ctx = (context())#{
        pool := {{192, 168, 1, 100}, {192, 168, 1, 102}},
        reserved := [{192, 168, 1, 100}, {192, 168, 1, 101}]
    },
    {ok, Ip, _} = erldns_dhcp_leases:offer(?UNKNOWN_MAC, undefined, Ctx, erldns_dhcp_leases:new()),
    ?assertEqual({192, 168, 1, 102}, Ip).

requested_address_is_honoured(_) ->
    Ctx = context(),
    Wanted = {192, 168, 1, 150},
    {ok, Wanted, _} = erldns_dhcp_leases:offer(?UNKNOWN_MAC, Wanted, Ctx, erldns_dhcp_leases:new()),
    %% Unless it is outside the pool, in which case any free address will do.
    {ok, Other, _} = erldns_dhcp_leases:offer(
        ?UNKNOWN_MAC, {10, 0, 0, 1}, Ctx, erldns_dhcp_leases:new()
    ),
    ?assertEqual({192, 168, 1, 100}, Other).

pool_can_run_out(_) ->
    Ctx = (context())#{pool := {{192, 168, 1, 100}, {192, 168, 1, 100}}},
    {ok, _, Table} = erldns_dhcp_leases:offer(
        ?UNKNOWN_MAC, undefined, Ctx, erldns_dhcp_leases:new()
    ),
    ?assertEqual(none, erldns_dhcp_leases:offer({9, 9, 9, 9, 9, 9}, undefined, Ctx, Table)),
    ?assertEqual(
        none, erldns_dhcp_leases:offer(?UNKNOWN_MAC, undefined, #{pool => undefined}, Table)
    ).

leases_expire(_) ->
    Now = 1000,
    Ctx = (context())#{now := Now, ttl := 10, pool := {{192, 168, 1, 100}, {192, 168, 1, 100}}},
    {ok, Ip, Table} = erldns_dhcp_leases:offer(
        ?UNKNOWN_MAC, undefined, Ctx, erldns_dhcp_leases:new()
    ),
    Later = Ctx#{now := Now + 11},
    ?assertEqual(
        undefined, erldns_dhcp_leases:find(?UNKNOWN_MAC, erldns_dhcp_leases:purge(Now + 11, Table))
    ),
    %% The one address is free again, for whoever asks next.
    {ok, Ip, _} = erldns_dhcp_leases:offer({9, 9, 9, 9, 9, 9}, undefined, Later, Table).

declined_addresses_are_held_back(_) ->
    Ctx = (context())#{pool := {{192, 168, 1, 100}, {192, 168, 1, 101}}},
    Table = erldns_dhcp_leases:decline(
        {192, 168, 1, 100}, maps:get(now, Ctx), erldns_dhcp_leases:new()
    ),
    {ok, Ip, _} = erldns_dhcp_leases:offer(?UNKNOWN_MAC, undefined, Ctx, Table),
    ?assertEqual({192, 168, 1, 101}, Ip).

%% Against a running server

static_binding_is_offered(Config) ->
    Offer = exchange(Config, discover(?KNOWN_MAC)),
    ?assertEqual(offer, Offer#dhcp_package.message_type),
    ?assertEqual({192, 168, 1, 10}, yiaddr(Offer)),
    ?assertEqual(
        erldns_dhcp_package:ip_to_int(?SERVER_ID),
        erldns_dhcp_package:get_option(dhcp_server_identifier, Offer)
    ),
    ?assertEqual(
        erldns_dhcp_package:ip_to_int({255, 255, 255, 0}),
        erldns_dhcp_package:get_option(subnet_mask, Offer)
    ),
    ?assertEqual(~"home.lan", erldns_dhcp_package:get_option(domain_name, Offer)),
    ?assertEqual(~"nas", erldns_dhcp_package:get_option(hostname, Offer)),
    ?assertEqual(43200, erldns_dhcp_package:get_option(ip_address_lease_time, Offer)),
    Ack = exchange(Config, request(?KNOWN_MAC, {192, 168, 1, 10})),
    ?assertEqual(ack, Ack#dhcp_package.message_type),
    ?assertEqual({192, 168, 1, 10}, yiaddr(Ack)).

pool_serves_unknown_clients(Config) ->
    Offer = exchange(Config, discover(?UNKNOWN_MAC)),
    ?assertEqual(offer, Offer#dhcp_package.message_type),
    Ip = yiaddr(Offer),
    ?assertMatch({192, 168, 1, N} when N >= 100 andalso N =< 199, Ip),
    Ack = exchange(Config, request(?UNKNOWN_MAC, Ip)),
    ?assertEqual(ack, Ack#dhcp_package.message_type),
    ?assertEqual(Ip, yiaddr(Ack)),
    Node = proplists:get_value(node, Config),
    ?assertMatch(
        [{?UNKNOWN_MAC, #{ip := Ip, state := bound}}],
        erpc:call(Node, erldns_dhcp_server, leases, [])
    ).

request_for_the_wrong_address_is_naked(Config) ->
    %% The address belongs to another machine by static binding.
    Nak = exchange(Config, request(?KNOWN_MAC, {192, 168, 1, 20})),
    ?assertEqual(nak, Nak#dhcp_package.message_type),
    ?assertEqual(
        erldns_dhcp_package:ip_to_int(?SERVER_ID),
        erldns_dhcp_package:get_option(dhcp_server_identifier, Nak)
    ).

inform_gets_options_without_a_lease(Config) ->
    Request = (discover(?KNOWN_MAC))#dhcp_package{
        message_type = inform, ciaddr = erldns_dhcp_package:ip_to_int({192, 168, 1, 10})
    },
    Ack = exchange(Config, Request),
    ?assertEqual(ack, Ack#dhcp_package.message_type),
    ?assertEqual(0, Ack#dhcp_package.yiaddr),
    ?assertEqual(undefined, erldns_dhcp_package:get_option(ip_address_lease_time, Ack)),
    ?assertNotEqual(undefined, erldns_dhcp_package:get_option(domain_name_server, Ack)).

relayed_request_uses_its_own_subnet(Config) ->
    Offer = relayed(Config, discover(?VM_MAC), ?RELAY),
    ?assertEqual(offer, Offer#dhcp_package.message_type),
    %% The static binding of the relayed subnet, with that subnet's own options.
    ?assertEqual({127, 0, 0, 50}, yiaddr(Offer)),
    ?assertEqual(erldns_dhcp_package:ip_to_int(?RELAY), Offer#dhcp_package.giaddr),
    ?assertEqual(~"vm.lan", erldns_dhcp_package:get_option(domain_name, Offer)),
    ?assertEqual(~"vm1", erldns_dhcp_package:get_option(hostname, Offer)),
    ?assertEqual(
        erldns_dhcp_package:ip_to_int({255, 255, 255, 0}),
        erldns_dhcp_package:get_option(subnet_mask, Offer)
    ),
    ?assertEqual(
        [erldns_dhcp_package:ip_to_int({127, 0, 0, 1})],
        erldns_dhcp_package:get_option(router_address, Offer)
    ),
    Ack = relayed(Config, request(?VM_MAC, {127, 0, 0, 50}, {127, 0, 0, 1}), ?RELAY),
    ?assertEqual(ack, Ack#dhcp_package.message_type),
    %% An unknown client is served from that subnet's pool, not from the LAN's.
    Pooled = relayed(Config, discover(?UNKNOWN_MAC), ?RELAY),
    ?assertMatch({127, 0, 0, N} when N >= 100 andalso N =< 199, yiaddr(Pooled)),
    %% A relay on a network nobody described is not ours to answer: the reply
    %% would come back to this socket, and none does.
    ?assertEqual(timeout, relayed(Config, discover(?UNKNOWN_MAC), {127, 1, 0, 1})).

%% Helpers

context() ->
    #{
        pool => {{192, 168, 1, 100}, {192, 168, 1, 199}},
        reserved => [],
        now => erlang:system_time(second),
        ttl => 3600
    }.

discover(Mac) ->
    #dhcp_package{
        op = request,
        htype = ethernet,
        hlen = 6,
        xid = rand:uniform(16#FFFFFFFF),
        flags = [broadcast],
        chaddr = Mac,
        message_type = discover
    }.

request(Mac, Ip) ->
    request(Mac, Ip, ?SERVER_ID).

request(Mac, Ip, ServerId) ->
    erldns_dhcp_package:set_options(
        [
            {requested_ip_address, erldns_dhcp_package:ip_to_int(Ip)},
            {dhcp_server_identifier, erldns_dhcp_package:ip_to_int(ServerId)}
        ],
        (discover(Mac))#dhcp_package{message_type = request}
    ).

%% Send as a client would, from port 68, and read the broadcast reply back.
exchange(_Config, Request) ->
    {ok, Socket} = gen_udp:open(68, [
        binary, inet, {broadcast, true}, {reuseaddr, true}, {active, false}
    ]),
    try
        Packet = erldns_dhcp_package:encode(Request),
        ok = gen_udp:send(Socket, {127, 0, 0, 1}, 67, Packet),
        {ok, {_, _, Reply}} = gen_udp:recv(Socket, 0, 5000),
        {ok, Decoded} = erldns_dhcp_package:decode(Reply),
        Decoded
    after
        gen_udp:close(Socket)
    end.

%% Send as a relay agent would: from port 67, with the relay's own address in
%% giaddr, and read the reply that comes back to that address.
relayed(_Config, Request, GiAddr) ->
    {ok, Socket} = gen_udp:open(67, [
        binary, inet, {ip, GiAddr}, {reuseaddr, true}, {active, false}
    ]),
    try
        Relayed = Request#dhcp_package{giaddr = erldns_dhcp_package:ip_to_int(GiAddr)},
        Packet = erldns_dhcp_package:encode(Relayed),
        ok = gen_udp:send(Socket, {127, 0, 0, 1}, 67, Packet),
        case gen_udp:recv(Socket, 0, 1500) of
            {ok, {_, _, Reply}} ->
                {ok, Decoded} = erldns_dhcp_package:decode(Reply),
                Decoded;
            {error, timeout} ->
                timeout
        end
    after
        gen_udp:close(Socket)
    end.

yiaddr(#dhcp_package{yiaddr = YiAddr}) ->
    erldns_dhcp_package:int_to_ip(YiAddr).

can_bind() ->
    case gen_udp:open(67, [binary, {reuseaddr, true}]) of
        {ok, Socket} ->
            gen_udp:close(Socket),
            true;
        {error, _} ->
            false
    end.

lan_file(Config) ->
    Dir = proplists:get_value(priv_dir, Config),
    File = filename:join(Dir, "dhcp_lan.config"),
    Defaults = [
        {domain, "home.lan"},
        {network, "192.168.1.0/24"},
        {dhcp, [{pool, {"192.168.1.100", "192.168.1.199"}}, {on_bind_error, crash}]}
    ],
    Hosts = [
        {gw, "192.168.1.1", "52:54:00:aa:bb:01"},
        {nas, "192.168.1.10", "52:54:00:aa:bb:02"},
        {printer, "192.168.1.20", "52:54:00:aa:bb:03"}
    ],
    %% A second network, served through a relay agent on 127.0.0.2.
    Relayed =
        {subnet, vms, [
            {domain, "vm.lan"},
            {network, "127.0.0.0/24"},
            {router, "127.0.0.1"},
            {dns, ["127.0.0.1"]},
            {ns, ["gw.home.lan."]},
            {hosts, [{vm1, "127.0.0.50", "52:54:00:cc:dd:01"}]},
            {dhcp, [{pool, {"127.0.0.100", "127.0.0.199"}}]}
        ]},
    Contents = io_lib:format("{defaults, ~p}.~n{hosts, ~p}.~n~p.~n", [Defaults, Hosts, Relayed]),
    ok = file:write_file(File, unicode:characters_to_binary(Contents)),
    File.

%% A BOOTP header with the given option bytes after the magic cookie.
header(Options) ->
    <<1, 1, 6, 0, 1:32, 0:16, 0:16, 0:32, 0:32, 0:32, 0:32, 0:(16 * 8), 0:(64 * 8), 0:(128 * 8), 99,
        130, 83, 99, Options/binary>>.

discover_packet() ->
    <<1, 1, 6, 0, 227, 48, 230, 107, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16,
        154, 221, 112, 125, 122, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0:(64 * 8), 0:(128 * 8), 99, 130, 83,
        99, 53, 1, 1, 55, 9, 1, 3, 6, 15, 119, 95, 252, 44, 46, 57, 2, 5, 220, 61, 7, 1, 16, 154,
        221, 112, 125, 122, 51, 4, 0, 118, 167, 0, 12, 12, 83, 99, 104, 114, 111, 101, 100, 105,
        110, 103, 101, 114, 255, 0, 0, 0, 0>>.
