-module(forwarder_SUITE).
-compile([export_all, nowarn_export_all]).

-behaviour(ct_suite).

-include_lib("stdlib/include/assert.hrl").
-include_lib("dns_erlang/include/dns.hrl").

%% Names the upstream in this suite knows about. `big' is only answerable over
%% TCP, `silent' is never answered at all.
-define(OUTSIDE, ~"outside.example").
-define(BIG, ~"big.example").
-define(SILENT, ~"silent.example").

-spec all() -> [ct_suite:ct_test_def()].
all() ->
    [{group, forwarding}, {group, disabled}].

-spec groups() -> [ct_suite:ct_group_def()].
groups() ->
    [
        {forwarding, [], [
            local_zones_stay_authoritative,
            outside_names_are_forwarded,
            answers_are_cached,
            truncated_answers_are_retried_over_tcp,
            silent_upstream_is_servfail,
            recursion_not_desired_is_not_forwarded
        ]},
        {disabled, [], [
            without_forwarders_the_pipe_is_disabled
        ]}
    ].

init_per_group(forwarding, Config) ->
    {Upstream, Port} = start_upstream(),
    File = lan_file(Config, [{forwarders, [{"127.0.0.1", Port}]}]),
    start_erldns([{upstream, Upstream} | Config], File);
init_per_group(disabled, Config) ->
    File = lan_file(Config, []),
    start_erldns(Config, File).

end_per_group(_, Config) ->
    case proplists:get_value(upstream, Config) of
        undefined -> ok;
        Pid -> Pid ! stop
    end,
    app_helper:stop(Config).

start_erldns(Config, File) ->
    app_helper:start_per_suite(Config, [
        {erldns, [
            {listeners, [#{name => inet_1, port => 0, ip => "127.0.0.1"}]},
            {zones, #{}},
            {lan, #{file => File}},
            %% Short enough that the unanswered case does not slow the suite down.
            {forwarder_timeout, 500},
            {packet_pipeline, [
                erldns_edns,
                erldns_questions,
                erldns_packet_cache,
                erldns_forwarder,
                erldns_resolver,
                erldns_sorter,
                erldns_section_counter,
                erldns_packet_cache,
                erldns_empty_verification
            ]}
        ]}
    ]).

%% Forwarding

local_zones_stay_authoritative(Config) ->
    Before = upstream_count(Config),
    Reply = query(Config, ~"nas.home.lan", ?DNS_TYPE_A, true),
    ?assert(Reply#dns_message.aa),
    ?assertMatch(
        [#dns_rr{data = #dns_rrdata_a{ip = {192, 168, 1, 10}}}],
        Reply#dns_message.answers
    ),
    %% The resolver behind the pipe answered; nothing left the machine.
    ?assertEqual(Before, upstream_count(Config)).

outside_names_are_forwarded(Config) ->
    Before = upstream_count(Config),
    Reply = query(Config, ?OUTSIDE, ?DNS_TYPE_A, true),
    ?assertNot(Reply#dns_message.aa),
    ?assert(Reply#dns_message.ra),
    ?assertEqual(?DNS_RCODE_NOERROR, Reply#dns_message.rc),
    ?assertMatch(
        [#dns_rr{data = #dns_rrdata_a{ip = {203, 0, 113, 9}}}],
        Reply#dns_message.answers
    ),
    ?assertEqual(Before + 1, upstream_count(Config)).

answers_are_cached(Config) ->
    Before = upstream_count(Config),
    Reply = query(Config, ?OUTSIDE, ?DNS_TYPE_A, true),
    ?assertMatch(
        [#dns_rr{data = #dns_rrdata_a{ip = {203, 0, 113, 9}}}],
        Reply#dns_message.answers
    ),
    %% `erldns_packet_cache' stores only authoritative answers, so this one is
    %% the forwarder's own cache doing its job.
    ?assertEqual(Before, upstream_count(Config)).

truncated_answers_are_retried_over_tcp(Config) ->
    Reply = query(Config, ?BIG, ?DNS_TYPE_A, true),
    ?assertEqual(?DNS_RCODE_NOERROR, Reply#dns_message.rc),
    ?assertMatch(
        [#dns_rr{data = #dns_rrdata_a{ip = {203, 0, 113, 10}}}],
        Reply#dns_message.answers
    ).

silent_upstream_is_servfail(Config) ->
    Reply = query(Config, ?SILENT, ?DNS_TYPE_A, true),
    ?assertEqual(?DNS_RCODE_SERVFAIL, Reply#dns_message.rc),
    ?assert(Reply#dns_message.ra).

%% A client that did not ask for recursion gets the authoritative answer it
%% would have got before, which for a name outside every zone is REFUSED.
recursion_not_desired_is_not_forwarded(Config) ->
    Before = upstream_count(Config),
    Reply = query(Config, ~"elsewhere.example", ?DNS_TYPE_A, false),
    ?assertEqual(?DNS_RCODE_REFUSED, Reply#dns_message.rc),
    ?assertEqual(Before, upstream_count(Config)).

%% Without forwarders

without_forwarders_the_pipe_is_disabled(Config) ->
    Node = proplists:get_value(node, Config),
    ?assertNot(erpc:call(Node, erldns_pipeline, is_pipe_configured, [erldns_forwarder])),
    %% And the server is the authoritative-only one it was before.
    Reply = query(Config, ?OUTSIDE, ?DNS_TYPE_A, true),
    ?assertEqual(?DNS_RCODE_REFUSED, Reply#dns_message.rc),
    ?assertMatch(
        [#dns_rr{data = #dns_rrdata_a{ip = {192, 168, 1, 10}}}],
        (query(Config, ~"nas.home.lan", ?DNS_TYPE_A, true))#dns_message.answers
    ).

%% The server under test

query(Config, Name, Type, Recursive) ->
    Port = app_helper:get_configured_port(Config, inet_1, udp),
    Msg = #dns_message{
        id = dns:random_id(),
        rd = Recursive,
        qc = 1,
        questions = [#dns_query{name = Name, type = Type}]
    },
    {ok, Socket} = gen_udp:open(0, [binary, inet, {active, false}]),
    try
        ok = gen_udp:send(Socket, {127, 0, 0, 1}, Port, dns:encode_message(Msg)),
        {ok, {_, _, Packet}} = gen_udp:recv(Socket, 0, 5000),
        dns:decode_message(Packet)
    after
        gen_udp:close(Socket)
    end.

%% A stand-in upstream resolver, answering over UDP and TCP and counting the
%% queries it was asked, so the cache can be told apart from a second lookup.

%% Deliberately unlinked: `init_per_group' returns and its process goes away
%% long before the test cases run.
start_upstream() ->
    Parent = self(),
    spawn(fun() -> upstream_init(Parent) end),
    receive
        {upstream_ready, Pid, Port} -> {Pid, Port}
    after 5000 ->
        error(upstream_did_not_start)
    end.

upstream_init(Parent) ->
    {ok, Udp} = gen_udp:open(0, [binary, inet, {ip, {127, 0, 0, 1}}, {active, true}]),
    {ok, {_, Port}} = inet:sockname(Udp),
    {ok, Listen} = gen_tcp:listen(Port, [
        binary, inet, {ip, {127, 0, 0, 1}}, {active, false}, {reuseaddr, true}, {packet, 2}
    ]),
    spawn_link(fun() -> tcp_loop(Listen) end),
    Parent ! {upstream_ready, self(), Port},
    udp_loop(Udp, 0).

udp_loop(Socket, Count) ->
    receive
        {udp, Socket, Ip, Port, Packet} ->
            case answer(dns:decode_message(Packet)) of
                ignore ->
                    udp_loop(Socket, Count + 1);
                Reply ->
                    ok = gen_udp:send(Socket, Ip, Port, dns:encode_message(Reply)),
                    udp_loop(Socket, Count + 1)
            end;
        {count, From} ->
            From ! {count, Count},
            udp_loop(Socket, Count);
        stop ->
            gen_udp:close(Socket)
    end.

tcp_loop(Listen) ->
    case gen_tcp:accept(Listen) of
        {ok, Socket} ->
            serve_tcp(Socket),
            tcp_loop(Listen);
        {error, _} ->
            ok
    end.

serve_tcp(Socket) ->
    case gen_tcp:recv(Socket, 0, 5000) of
        {ok, Packet} ->
            case answer(dns:decode_message(Packet), tcp) of
                ignore -> ok;
                Reply -> gen_tcp:send(Socket, dns:encode_message(Reply))
            end;
        {error, _} ->
            ok
    end,
    gen_tcp:close(Socket).

answer(Msg) ->
    answer(Msg, udp).

answer(#dns_message{questions = [#dns_query{name = Name}]} = Msg, Transport) ->
    reply(dns_domain:to_lower(Name), Transport, Msg);
answer(_, _) ->
    ignore.

reply(?OUTSIDE, _, Msg) ->
    answered(Msg, {203, 0, 113, 9});
reply(?BIG, tcp, Msg) ->
    answered(Msg, {203, 0, 113, 10});
reply(?BIG, udp, Msg) ->
    %% Too big for this transport; come back over TCP.
    (base(Msg))#dns_message{tc = true};
reply(?SILENT, _, _) ->
    ignore;
reply(_, _, Msg) ->
    (base(Msg))#dns_message{rc = ?DNS_RCODE_NXDOMAIN}.

answered(#dns_message{questions = [#dns_query{name = Name}]} = Msg, Ip) ->
    Rr = #dns_rr{
        name = Name,
        type = ?DNS_TYPE_A,
        class = ?DNS_CLASS_IN,
        ttl = 60,
        data = #dns_rrdata_a{ip = Ip}
    },
    (base(Msg))#dns_message{anc = 1, answers = [Rr]}.

base(#dns_message{id = Id, questions = Questions}) ->
    #dns_message{
        id = Id,
        qr = true,
        rd = true,
        ra = true,
        qc = length(Questions),
        questions = Questions
    }.

upstream_count(Config) ->
    Pid = proplists:get_value(upstream, Config),
    Pid ! {count, self()},
    receive
        {count, Count} -> Count
    after 5000 ->
        error(upstream_not_answering)
    end.

lan_file(Config, Extra) ->
    Dir = proplists:get_value(priv_dir, Config),
    File = filename:join(Dir, "forwarder_lan.config"),
    Defaults = [{domain, "home.lan"}, {network, "192.168.1.0/24"}, {dhcp, [{enabled, false}]}],
    Hosts = [{gw, "192.168.1.1"}, {nas, "192.168.1.10"}],
    Contents = io_lib:format("{defaults, ~p}.~n{hosts, ~p}.~n", [Defaults ++ Extra, Hosts]),
    ok = file:write_file(File, unicode:characters_to_binary(Contents)),
    File.
