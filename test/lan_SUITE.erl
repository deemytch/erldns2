-module(lan_SUITE).
-compile([export_all, nowarn_export_all]).

-behaviour(ct_suite).

-include_lib("common_test/include/ct.hrl").
-include_lib("stdlib/include/assert.hrl").
-include_lib("dns_erlang/include/dns.hrl").

-define(HOSTS, [
    {gw, "192.168.1.1", "52:54:00:aa:bb:01"},
    {nas, "192.168.1.10", "52:54:00:aa:bb:02", [{aliases, [files]}]},
    {printer, "192.168.1.20", "52:54:00:aa:bb:03"},
    {vpn, "192.168.1.40", undefined}
]).

-spec all() -> [ct_suite:ct_test_def()].
all() ->
    [{group, expand}, {group, zones}, {group, server}].

-spec groups() -> [ct_suite:ct_group_def()].
groups() ->
    [
        {expand, [parallel], [
            defaults_are_derived,
            explicit_values_win,
            addresses_and_macs_are_parsed,
            network_is_derived_from_hosts,
            bad_input_is_reported,
            file_is_consulted,
            inline_defaults_override_the_file,
            subnets_and_includes_are_expanded
        ]},
        {zones, [parallel], [
            forward_zone_has_apex_and_hosts,
            reverse_zone_follows_the_prefix,
            reverse_zone_widens_with_the_prefix,
            no_ptr_is_honoured
        ]},
        {server, [], [
            zones_are_served,
            native_zone_wins_over_generated,
            reload_picks_up_changes,
            dropped_in_hosts_are_picked_up
        ]}
    ].

-spec init_per_suite(ct_suite:ct_config()) -> ct_suite:ct_config().
init_per_suite(Config) ->
    Config.

-spec end_per_suite(ct_suite:ct_config()) -> ok.
end_per_suite(_) ->
    ok.

init_per_group(server, Config0) ->
    Dir = drop_in_dir(Config0, "lan.d"),
    Config = [{drop_in_dir, Dir} | Config0],
    File = write_lan_config(Config, "server.config", default_defaults(), ?HOSTS, server_extras()),
    %% A zone with no keysets on purpose: `priv/zones/example.com.json' is signed
    %% with an ML-DSA-44 key, which needs a `crypto' built against OpenSSL 3.5 or
    %% newer, and this case is about the loader, not about DNSSEC.
    Zone = filename:join([?config(data_dir, Config), "standard.json"]),
    app_helper:start_per_suite([{lan_file, File} | Config], [
        {erldns, [
            {listeners, [#{name => inet_1, port => 0, ip => "127.0.0.1"}]},
            {zones, #{path => Zone}},
            {lan, #{file => File}}
        ]}
    ]);
init_per_group(_, Config) ->
    Config.

end_per_group(server, Config) ->
    app_helper:stop(Config);
end_per_group(_, _) ->
    ok.

%% Expansion

defaults_are_derived(_) ->
    Config = erldns_lan_config:expand(default_defaults(), ?HOSTS),
    ?assertMatch(#{domain := ~"home.lan."}, Config),
    ?assertMatch(#{netmask := {255, 255, 255, 0}}, Config),
    ?assertMatch(#{broadcast := {192, 168, 1, 255}}, Config),
    %% The first address of the network, and the host sitting on it as the
    %% nameserver, and that nameserver's address as the resolver to advertise.
    ?assertMatch(#{router := {192, 168, 1, 1}}, Config),
    ?assertMatch(#{ns := [~"gw.home.lan."]}, Config),
    ?assertMatch(#{dns := [{192, 168, 1, 1}]}, Config),
    ?assertMatch(#{soa := #{mname := ~"gw.home.lan.", rname := ~"hostmaster.home.lan."}}, Config),
    ?assertMatch(#{dhcp := #{enabled := true, lease_time := 43200}}, Config),
    #{dhcp := Dhcp} = Config,
    ?assertEqual(21600, maps:get(renewal_time, Dhcp)),
    ?assertEqual(37800, maps:get(rebinding_time, Dhcp)),
    ?assertEqual({192, 168, 1, 1}, maps:get(server_id, Dhcp)).

explicit_values_win(_) ->
    Defaults = [
        {domain, "office.example"},
        {network, "10.0.0.0/16"},
        {router, "10.0.0.254"},
        {dns, ["10.0.0.53", "10.0.0.54"]},
        {ttl, 60},
        {ns, ["ns1", "ns2.elsewhere."]},
        {soa, [{rname, "root"}, {serial, 7}, {refresh, 11}]},
        {dhcp, [{lease_time, 600}, {server_id, "10.0.0.53"}]}
    ],
    Config = erldns_lan_config:expand(Defaults, [{a, "10.0.0.1"}]),
    ?assertMatch(#{domain := ~"office.example.", ttl := 60}, Config),
    ?assertMatch(#{network := {{10, 0, 0, 0}, 16}, netmask := {255, 255, 0, 0}}, Config),
    ?assertMatch(#{router := {10, 0, 0, 254}}, Config),
    ?assertMatch(#{dns := [{10, 0, 0, 53}, {10, 0, 0, 54}]}, Config),
    %% A name with a trailing dot is absolute and is not qualified again.
    ?assertMatch(#{ns := [~"ns1.office.example.", ~"ns2.elsewhere."]}, Config),
    ?assertMatch(#{soa := #{serial := 7, refresh := 11, rname := ~"root.office.example."}}, Config),
    ?assertMatch(#{dhcp := #{lease_time := 600, server_id := {10, 0, 0, 53}}}, Config).

addresses_and_macs_are_parsed(_) ->
    Hosts = [
        {a, "192.168.1.5", "52:54:00:AA:BB:01"},
        {b, {192, 168, 1, 6}, "52-54-00-aa-bb-02"},
        {c, "192.168.1.7", {16#52, 16#54, 0, 16#aa, 16#bb, 3}}
    ],
    #{hosts := [A, B, C]} = erldns_lan_config:expand(default_defaults(), Hosts),
    ?assertEqual({16#52, 16#54, 0, 16#aa, 16#bb, 1}, maps:get(mac, A)),
    ?assertEqual({16#52, 16#54, 0, 16#aa, 16#bb, 2}, maps:get(mac, B)),
    ?assertEqual({16#52, 16#54, 0, 16#aa, 16#bb, 3}, maps:get(mac, C)),
    ?assertEqual({192, 168, 1, 6}, maps:get(ip, B)),
    ?assertEqual(~"52:54:00:aa:bb:01", erldns_lan_config:format_mac(maps:get(mac, A))).

network_is_derived_from_hosts(_) ->
    Config = erldns_lan_config:expand([{domain, "x"}], [{a, "10.1.2.3"}]),
    ?assertMatch(#{network := {{10, 1, 2, 0}, 24}}, Config).

bad_input_is_reported(_) ->
    ?assertError(
        {badlan, {{host, a}, "nope", invalid_ipv4_address}},
        erldns_lan_config:expand(default_defaults(), [{a, "nope"}])
    ),
    ?assertError(
        {badlan, {{host, a}, "zz:zz", invalid_mac_address}},
        erldns_lan_config:expand(default_defaults(), [{a, "10.0.0.1", "zz:zz"}])
    ),
    ?assertError(
        {badlan, {network, 4, prefix_out_of_range}},
        erldns_lan_config:expand([{network, "10.0.0.0/4"}], [{a, "10.0.0.1"}])
    ),
    ?assertError(
        {badlan, {pool, _, reversed}},
        erldns_lan_config:expand(
            [{dhcp, [{pool, {"192.168.1.200", "192.168.1.100"}}]}],
            [{a, "192.168.1.1"}]
        )
    ).

file_is_consulted(Config) ->
    File = write_lan_config(Config, "consult.config", default_defaults(), ?HOSTS),
    Loaded = erldns_lan_config:load(File),
    Primary = erldns_lan_config:primary(Loaded),
    ?assertMatch(#{domain := ~"home.lan."}, Primary),
    ?assertEqual(4, length(maps:get(hosts, Primary))),
    ?assertEqual([Primary], erldns_lan_config:subnets(Loaded)),
    ?assertEqual(disabled, erldns_lan_config:load(undefined)),
    ?assertEqual(disabled, erldns_lan_config:load("/nonexistent/lan.config")).

inline_defaults_override_the_file(Config) ->
    File = write_lan_config(Config, "override.config", default_defaults(), ?HOSTS),
    Loaded = erldns_lan_config:load(#{file => File, defaults => [{domain, "other.lan"}]}),
    Primary = erldns_lan_config:primary(Loaded),
    ?assertMatch(#{domain := ~"other.lan."}, Primary),
    %% Everything not overridden still comes from the file.
    ?assertMatch(#{network := {{192, 168, 1, 0}, 24}}, Primary).

subnets_and_includes_are_expanded(Config) ->
    Dir = drop_in_dir(Config, "expand.d"),
    ok = file:write_file(
        filename:join(Dir, "vm.config"),
        <<
            "{\"arch-i2\", \"10.77.0.100\", \"52:54:00:1a:2b:3c\"}.\n"
            "{hosts, [{\"arch-i3\", \"10.77.0.101\"}]}.\n"
            "{desktop, \"192.168.1.50\"}.\n"
        >>
    ),
    File = write_lan_config(Config, "subnets.config", default_defaults(), ?HOSTS, [
        {subnet, qemu, [{domain, "qemu"}, {network, "10.77.0.0/24"}, {router, "10.77.0.1"}]},
        {include, "expand.d/*.config"}
    ]),
    Loaded = erldns_lan_config:load(File),
    [Primary, Qemu] = erldns_lan_config:subnets(Loaded),
    ?assertEqual(~"primary", maps:get(name, Primary)),
    ?assertEqual(~"qemu", maps:get(name, Qemu)),
    %% Every dropped-in host joined the subnet holding its address.
    ?assertEqual(5, length(maps:get(hosts, Primary))),
    ?assertEqual(
        [~"arch-i2.qemu.", ~"arch-i3.qemu."], [F || #{fqdn := F} <- maps:get(hosts, Qemu)]
    ),
    ?assertMatch(#{router := {10, 77, 0, 1}, netmask := {255, 255, 255, 0}}, Qemu),
    ?assertEqual(Qemu, erldns_lan_config:subnet_for({10, 77, 0, 100}, Loaded)),
    ?assertEqual(Primary, erldns_lan_config:subnet_for({192, 168, 1, 7}, Loaded)),
    ?assertEqual(undefined, erldns_lan_config:subnet_for({8, 8, 8, 8}, Loaded)),
    %% Each subnet keeps its own zones, and the MAC binding came along.
    ?assertMatch(
        #{fqdn := ~"arch-i2.qemu.", dhcp := true},
        erldns_lan_config:host_by_mac({16#52, 16#54, 0, 16#1a, 16#2b, 16#3c}, Qemu)
    ),
    ?assertMatch([{~"qemu.", _}, {~"0.77.10.in-addr.arpa.", _}], erldns_lan_zones:build(Qemu)),
    %% An include file carries hosts and nothing else.
    ok = file:write_file(filename:join(Dir, "bad.config"), <<"{defaults, [{domain, \"x\"}]}.\n">>),
    ?assertError({badlan, {file, _, {hosts_only_in, defaults}}}, erldns_lan_config:load(File)).

%% Zone building

forward_zone_has_apex_and_hosts(_) ->
    Config = erldns_lan_config:expand(default_defaults(), ?HOSTS),
    [{~"home.lan.", Records} | _] = erldns_lan_zones:build(Config),
    ?assertMatch([#dns_rr{}], of_type(Records, ?DNS_TYPE_SOA)),
    ?assertMatch(
        [#dns_rr{data = #dns_rrdata_ns{dname = ~"gw.home.lan."}}],
        of_type(
            Records, ?DNS_TYPE_NS
        )
    ),
    ?assertEqual(4, length(of_type(Records, ?DNS_TYPE_A))),
    ?assertMatch(
        [#dns_rr{name = ~"files.home.lan.", data = #dns_rrdata_cname{dname = ~"nas.home.lan."}}],
        of_type(Records, ?DNS_TYPE_CNAME)
    ),
    ?assertMatch(
        [#dns_rr{data = #dns_rrdata_a{ip = {192, 168, 1, 10}}}],
        [R || #dns_rr{name = ~"nas.home.lan.", type = ?DNS_TYPE_A} = R <- Records]
    ).

reverse_zone_follows_the_prefix(_) ->
    Config = erldns_lan_config:expand(default_defaults(), ?HOSTS),
    [_ | Reverse] = erldns_lan_zones:build(Config),
    ?assertMatch([{~"1.168.192.in-addr.arpa.", _}], Reverse),
    [{_, Records}] = Reverse,
    ?assertEqual(4, length(of_type(Records, ?DNS_TYPE_PTR))),
    ?assertMatch(
        [#dns_rr{data = #dns_rrdata_ptr{dname = ~"nas.home.lan."}}],
        [R || #dns_rr{name = ~"10.1.168.192.in-addr.arpa."} = R <- Records]
    ).

reverse_zone_widens_with_the_prefix(_) ->
    Defaults = [{domain, "big.lan"}, {network, "10.0.0.0/8"}],
    Config = erldns_lan_config:expand(Defaults, [{a, "10.1.2.3"}, {b, "10.4.5.6"}]),
    [_ | Reverse] = erldns_lan_zones:build(Config),
    ?assertMatch([{~"10.in-addr.arpa.", _}], Reverse).

no_ptr_is_honoured(_) ->
    Hosts = [{a, "192.168.1.5", undefined, [{no_ptr, true}]}, {b, "192.168.1.6"}],
    Config = erldns_lan_config:expand(default_defaults(), Hosts),
    [_ | [{_, Records}]] = erldns_lan_zones:build(Config),
    ?assertEqual(1, length(of_type(Records, ?DNS_TYPE_PTR))).

%% Against a running server

zones_are_served(Config) ->
    ?assertMatch(
        [#dns_rr{data = #dns_rrdata_a{ip = {192, 168, 1, 10}}}],
        query(Config, ~"nas.home.lan", ?DNS_TYPE_A)
    ),
    ?assertMatch(
        [#dns_rr{data = #dns_rrdata_ptr{dname = ~"printer.home.lan"}}],
        query(Config, ~"20.1.168.192.in-addr.arpa", ?DNS_TYPE_PTR)
    ),
    %% The alias resolves through to the address.
    Answers = query(Config, ~"files.home.lan", ?DNS_TYPE_A),
    ?assertMatch([#dns_rr{type = ?DNS_TYPE_CNAME} | _], Answers),
    %% The zone loaded from JSON is still there.
    ?assertNotEqual([], query(Config, ~"example.com", ?DNS_TYPE_SOA)).

native_zone_wins_over_generated(Config) ->
    Node = proplists:get_value(node, Config),
    %% A hand-written zone for the same name, with its own SOA and one A record
    %% that the short form would otherwise generate differently.
    Native = [
        #{~"name" => ~"override.lan", ~"type" => ~"SOA", ~"ttl" => 100, ~"data" => soa_json()},
        a_json(~"override.lan", ~"9.9.9.9"),
        a_json(~"kept.override.lan", ~"9.9.9.1")
    ],
    ok = erpc:call(Node, erldns_zone_cache, put_zone, [
        {~"override.lan", ~"native", decode_records(Node, ~"override.lan", Native)}
    ]),
    Lan = #{
        defaults => [{domain, "override.lan"}, {network, "192.168.9.0/24"}],
        hosts => [{kept, "192.168.9.1"}, {added, "192.168.9.2"}]
    },
    {ok, _} = erpc:call(Node, erldns_lan, reload, [Lan]),
    %% The native record survived, the new name was added.
    ?assertMatch(
        [#dns_rr{data = #dns_rrdata_a{ip = {9, 9, 9, 1}}}],
        records(Node, ~"kept.override.lan", ?DNS_TYPE_A)
    ),
    ?assertMatch(
        [#dns_rr{data = #dns_rrdata_a{ip = {192, 168, 9, 2}}}],
        records(Node, ~"added.override.lan", ?DNS_TYPE_A)
    ),
    %% And so did the hand-written SOA.
    ?assertMatch(
        [#dns_rr{ttl = 100}],
        records(Node, ~"override.lan", ?DNS_TYPE_SOA)
    ),
    %% Put the node back the way the other cases expect it.
    {ok, _} = erpc:call(Node, erldns_lan, reload, []).

reload_picks_up_changes(Config) ->
    Node = proplists:get_value(node, Config),
    File = proplists:get_value(lan_file, Config),
    Hosts = ?HOSTS ++ [{extra, "192.168.1.77", "52:54:00:aa:bb:77"}],
    ok = file:write_file(File, format_lan(default_defaults(), Hosts, server_extras())),
    {ok, 2} = erpc:call(Node, erldns_lan, reload, []),
    ?assertMatch(
        [#dns_rr{data = #dns_rrdata_a{ip = {192, 168, 1, 77}}}],
        records(Node, ~"extra.home.lan", ?DNS_TYPE_A)
    ),
    %% A host taken out of the file stops being served.
    ok = file:write_file(File, format_lan(default_defaults(), ?HOSTS, server_extras())),
    {ok, 2} = erpc:call(Node, erldns_lan, reload, []),
    ?assertEqual([], records(Node, ~"extra.home.lan", ?DNS_TYPE_A)),
    %% A file that does not parse leaves the running configuration alone.
    ok = file:write_file(File, <<"{defaults, [">>),
    ?assertMatch({error, _}, erpc:call(Node, erldns_lan, reload, [])),
    ?assertNotEqual([], records(Node, ~"nas.home.lan", ?DNS_TYPE_A)),
    ok = file:write_file(File, format_lan(default_defaults(), ?HOSTS, server_extras())),
    {ok, 2} = erpc:call(Node, erldns_lan, reload, []).

%% The include files are re-read on a timer, which is what lets another tool add
%% a host by dropping a file next to the configuration.
dropped_in_hosts_are_picked_up(Config) ->
    Node = proplists:get_value(node, Config),
    Drop = filename:join(?config(drop_in_dir, Config), "vm.config"),
    ok = file:write_file(Drop, <<"{vm1, \"192.168.1.90\", \"52:54:00:aa:bb:90\"}.\n">>),
    ?assertMatch(
        [#dns_rr{data = #dns_rrdata_a{ip = {192, 168, 1, 90}}}],
        until(fun() -> records(Node, ~"vm1.home.lan", ?DNS_TYPE_A) end, fun(R) -> R =/= [] end)
    ),
    ?assertMatch(
        [#dns_rr{data = #dns_rrdata_ptr{dname = ~"vm1.home.lan."}}],
        records(Node, ~"90.1.168.192.in-addr.arpa", ?DNS_TYPE_PTR)
    ),
    %% And when the file goes away, so does the host.
    ok = file:delete(Drop),
    ?assertEqual(
        [], until(fun() -> records(Node, ~"vm1.home.lan", ?DNS_TYPE_A) end, fun(R) -> R =:= [] end)
    ).

%% Helpers

default_defaults() ->
    [{domain, "home.lan"}, {network, "192.168.1.0/24"}].

server_extras() ->
    [{include, "lan.d/*.config"}, {watch, 100}].

until(Fun, Pred) ->
    until(Fun, Pred, 50).

until(Fun, _, 0) ->
    Fun();
until(Fun, Pred, Left) ->
    Value = Fun(),
    case Pred(Value) of
        true ->
            Value;
        false ->
            timer:sleep(100),
            until(Fun, Pred, Left - 1)
    end.

of_type(Records, Type) ->
    [R || #dns_rr{type = T} = R <- Records, T =:= Type].

records(Node, Name, Type) ->
    erpc:call(Node, erldns_zone_cache, get_records_by_name_and_type, [Name, Type]).

query(Config, Name, Type) ->
    Port = app_helper:get_configured_port(Config, inet_1, udp),
    Msg = #dns_message{
        id = dns:random_id(),
        rd = false,
        qc = 1,
        questions = [#dns_query{name = Name, type = Type}]
    },
    {ok, Socket} = gen_udp:open(0, [binary, inet, {active, false}]),
    try
        ok = gen_udp:send(Socket, {127, 0, 0, 1}, Port, dns:encode_message(Msg)),
        {ok, {_, _, Packet}} = gen_udp:recv(Socket, 0, 5000),
        #dns_message{answers = Answers} = dns:decode_message(Packet),
        Answers
    after
        gen_udp:close(Socket)
    end.

decode_records(Node, Zone, Json) ->
    erpc:call(Node, erldns_zones, decode_records, [Json, #{zone_name => Zone}]).

a_json(Name, Ip) ->
    #{~"name" => Name, ~"type" => ~"A", ~"ttl" => 100, ~"data" => #{~"ip" => Ip}}.

soa_json() ->
    #{
        ~"mname" => ~"ns.override.lan",
        ~"rname" => ~"root.override.lan",
        ~"serial" => 1,
        ~"refresh" => 1,
        ~"retry" => 1,
        ~"expire" => 1,
        ~"minimum" => 1
    }.

write_lan_config(Config, Name, Defaults, Hosts) ->
    write_lan_config(Config, Name, Defaults, Hosts, []).

write_lan_config(Config, Name, Defaults, Hosts, Extra) ->
    Dir = proplists:get_value(priv_dir, Config),
    File = filename:join(Dir, Name),
    ok = file:write_file(File, format_lan(Defaults, Hosts, Extra)),
    File.

format_lan(Defaults, Hosts) ->
    format_lan(Defaults, Hosts, []).

format_lan(Defaults, Hosts, Extra) ->
    unicode:characters_to_binary([
        io_lib:format("{defaults, ~p}.~n{hosts, ~p}.~n", [Defaults, Hosts]),
        [io_lib:format("~p.~n", [Term]) || Term <- Extra]
    ]).

drop_in_dir(Config, Name) ->
    Dir = filename:join(proplists:get_value(priv_dir, Config), Name),
    ok = filelib:ensure_path(Dir),
    Dir.
