-module(erldns_dhcp_server).
-moduledoc """
The DHCP service, driven by the same LAN configuration as the zones.

Everything a client is told comes out of `m:erldns_lan_config`: the address from
its `{Name, Ip, Mac}` line, the netmask and broadcast address from the network,
the resolver and the domain from the defaults. A host listed there with a
hardware address is a static binding; anything else is served from the pool, if
one is configured.

Requests arriving through a relay agent are served too: the relay's own address
in `giaddr` names the network the client is on, and the subnet configured for
that network decides the address and the options, with the reply going back to
the relay. Each subnet keeps its own lease table.

Upstream's design ran a `gen_fsm` per client. That buys nothing when the answer
is a table lookup, and `gen_fsm` has been deprecated since OTP 20 — its callbacks
warn, which `warnings_as_errors` makes fatal here — so the protocol is handled
directly and the only state worth keeping is the lease tables.
""".

-behaviour(gen_server).

-include_lib("kernel/include/logger.hrl").
-include_lib("erldns/include/erldns_dhcp.hrl").

-export([leases/0]).
-export([start_link/0, init/1, handle_call/3, handle_cast/2, handle_info/2, terminate/2]).

-define(LOG_META, #{domain => [erldns, dhcp]}).
-define(PURGE_INTERVAL(), timer:minutes(5)).

-record(state, {
    socket :: undefined | gen_udp:socket(),
    leases = #{} :: #{binary() => erldns_dhcp_leases:table()}
}).

-doc "The dynamic leases currently held, across all subnets, for inspection from the shell.".
-spec leases() -> [{erldns_lan_config:mac(), erldns_dhcp_leases:lease()}].
leases() ->
    gen_server:call(?MODULE, leases, timer:seconds(5)).

-doc false.
-spec start_link() -> gen_server:start_ret().
start_link() ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, noargs, []).

-doc false.
-spec init(noargs) -> {ok, dynamic()} | {stop, term()}.
init(noargs) ->
    process_flag(trap_exit, true),
    %% One socket serves every subnet; its settings come from the first one that
    %% asks for DHCP, which for a plain LAN is the only one there is.
    case [D || #{dhcp := #{enabled := true} = D} <- erldns_lan:subnets()] of
        [Dhcp | _] -> listen(Dhcp);
        [] -> {ok, #state{}}
    end.

listen(Dhcp) ->
    case open(Dhcp) of
        {ok, Socket} ->
            ?LOG_INFO(
                #{
                    what => dhcp_listening,
                    port => maps:get(port, Dhcp),
                    server_id => maps:get(server_id, Dhcp),
                    subnets => [
                        N
                     || #{name := N, dhcp := #{enabled := true}} <- erldns_lan:subnets()
                    ]
                },
                ?LOG_META
            ),
            erlang:send_after(?PURGE_INTERVAL(), self(), purge),
            {ok, #state{socket = Socket}};
        {error, Reason} ->
            report_bind_error(Reason, Dhcp)
    end.

open(#{port := Port, bind := Bind, interface := Interface}) ->
    Opts =
        [binary, inet, {broadcast, true}, {reuseaddr, true}, {active, true}] ++
            [{ip, Bind} || Bind =/= any] ++
            [{bind_to_device, Interface} || Interface =/= undefined],
    gen_udp:open(Port, Opts).

%% A DNS server that refuses to boot because port 67 needs root, or because
%% another DHCP daemon is still installed, is worse than one that says so.
report_bind_error(Reason, #{on_bind_error := crash}) ->
    {stop, {dhcp_bind_failed, Reason}};
report_bind_error(Reason, #{port := Port}) ->
    ?LOG_ERROR(
        #{what => dhcp_bind_failed, port => Port, reason => Reason, dhcp => disabled},
        ?LOG_META
    ),
    {ok, #state{socket = undefined}}.

-doc false.
-spec handle_info(dynamic(), dynamic()) -> {noreply, dynamic()}.
handle_info({udp, Socket, _SrcIp, _SrcPort, Packet}, #state{socket = Socket} = State) ->
    %% Upstream matched on source port 68, which silently dropped everything a
    %% relay agent forwards, since relays send from 67.
    case erldns_dhcp_package:decode(Packet) of
        {ok, Request} ->
            {noreply, dispatch(Request, State)};
        {error, Reason} ->
            ?LOG_DEBUG(#{what => dhcp_packet_rejected, reason => Reason}, ?LOG_META),
            {noreply, State}
    end;
handle_info(purge, #state{leases = Tables} = State) ->
    erlang:send_after(?PURGE_INTERVAL(), self(), purge),
    Now = erlang:system_time(second),
    Purged = maps:map(fun(_, Table) -> erldns_dhcp_leases:purge(Now, Table) end, Tables),
    {noreply, State#state{leases = Purged}};
handle_info(Info, State) ->
    ?LOG_INFO(#{what => unexpected_info, info => Info}, ?LOG_META),
    {noreply, State}.

-doc false.
-spec handle_call(dynamic(), gen_server:from(), dynamic()) -> {reply, dynamic(), dynamic()}.
handle_call(leases, _From, #state{leases = Tables} = State) ->
    {reply, lists:append([erldns_dhcp_leases:to_list(T) || T <- maps:values(Tables)]), State};
handle_call(Call, From, State) ->
    ?LOG_INFO(#{what => unexpected_call, from => From, call => Call}, ?LOG_META),
    {reply, not_implemented, State}.

-doc false.
-spec handle_cast(dynamic(), dynamic()) -> {noreply, dynamic()}.
handle_cast(Cast, State) ->
    ?LOG_INFO(#{what => unexpected_cast, cast => Cast}, ?LOG_META),
    {noreply, State}.

-doc false.
-spec terminate(term(), dynamic()) -> ok.
terminate(_, #state{socket = undefined}) ->
    ok;
terminate(_, #state{socket = Socket}) ->
    gen_udp:close(Socket).

%% Protocol

%% The subnet is looked up per packet rather than kept in the state, so a change
%% to the configuration takes effect on the next request. It is a persistent term.
dispatch(#dhcp_package{giaddr = 0} = Request, State) ->
    %% A limited broadcast carries nothing that names the network it came in on,
    %% so it is served from the primary subnet.
    serve(erldns_lan:config(), Request, State);
dispatch(#dhcp_package{giaddr = GiAddr} = Request, State) ->
    %% Relayed: the relay fills in its own address on the client's network, which
    %% is what picks the subnet to answer from.
    serve(erldns_lan:subnet_for(erldns_dhcp_package:int_to_ip(GiAddr)), Request, State).

serve(#{dhcp := #{enabled := true}} = Subnet, Request, State) ->
    reply(Request, Subnet, State);
serve(_, #dhcp_package{giaddr = GiAddr}, State) ->
    ?LOG_DEBUG(
        #{what => dhcp_out_of_scope, giaddr => erldns_dhcp_package:int_to_ip(GiAddr)},
        ?LOG_META
    ),
    State.

%% Deciding what to say and saying it are kept apart, so every reply leaves
%% through one place and the decisions can be read on their own.
reply(Request, Subnet, State) ->
    case handle(Request, Subnet, State) of
        {none, NewState} ->
            NewState;
        {Reply, NewState} ->
            send(Reply, NewState),
            NewState
    end.

handle(#dhcp_package{message_type = discover, chaddr = Mac} = Request, Subnet, State) ->
    case address_for(Mac, requested(Request), Subnet, State) of
        {Ip, Leases} ->
            {offer_for(Ip, Request, Subnet), store(Subnet, Leases, State)};
        none ->
            ?LOG_WARNING(
                #{
                    what => dhcp_no_address,
                    mac => erldns_lan_config:format_mac(Mac),
                    subnet => maps:get(name, Subnet)
                },
                ?LOG_META
            ),
            {none, State}
    end;
handle(#dhcp_package{message_type = request, chaddr = Mac} = Request, Subnet, State) ->
    case erldns_dhcp_package:get_option(dhcp_server_identifier, Request) of
        undefined ->
            confirm(Request, Subnet, State);
        ServerId ->
            case erldns_dhcp_package:int_to_ip(ServerId) =:= server_id(Subnet) of
                true ->
                    confirm(Request, Subnet, State);
                false ->
                    %% The client picked a different server; drop what we offered.
                    {none, release(Mac, Subnet, State)}
            end
    end;
handle(#dhcp_package{message_type = release, chaddr = Mac} = Request, Subnet, State) ->
    ?LOG_INFO(
        #{
            what => dhcp_release,
            mac => erldns_lan_config:format_mac(Mac),
            ip => erldns_dhcp_package:int_to_ip(Request#dhcp_package.ciaddr)
        },
        ?LOG_META
    ),
    {none, release(Mac, Subnet, State)};
handle(#dhcp_package{message_type = decline} = Request, Subnet, State) ->
    case requested(Request) of
        undefined ->
            {none, State};
        Ip ->
            ?LOG_WARNING(#{what => dhcp_declined, ip => Ip}, ?LOG_META),
            Now = erlang:system_time(second),
            Declined = erldns_dhcp_leases:decline(Ip, Now, leases(Subnet, State)),
            {none, store(Subnet, Declined, State)}
    end;
handle(#dhcp_package{message_type = inform} = Request, Subnet, State) ->
    %% The client configured itself and only wants the options.
    Reply = erldns_dhcp_package:reply_to(Request),
    Acked = Reply#dhcp_package{message_type = ack},
    {erldns_dhcp_package:set_options(inform_options(Subnet), Acked), State};
handle(#dhcp_package{message_type = Type}, _Subnet, State) ->
    ?LOG_DEBUG(#{what => dhcp_ignored, message_type => Type}, ?LOG_META),
    {none, State}.

%% REQUEST, in all three of the states RFC 2131 §4.3.2 allows it from: the client
%% names an address and we either confirm it or tell it to start over.
confirm(#dhcp_package{chaddr = Mac, ciaddr = CiAddr} = Request, Subnet, State) ->
    Wanted =
        case requested(Request) of
            undefined -> erldns_dhcp_package:int_to_ip(CiAddr);
            Ip -> Ip
        end,
    case entitled(Mac, Wanted, Subnet, State) of
        {ok, Leases} ->
            {ack_for(Wanted, Request, Subnet), store(Subnet, Leases, State)};
        no ->
            ?LOG_INFO(
                #{
                    what => dhcp_nak,
                    mac => erldns_lan_config:format_mac(Mac),
                    requested => Wanted
                },
                ?LOG_META
            ),
            {nak_for(Request, Subnet), release(Mac, Subnet, State)}
    end.

%% May this hardware address use this address? A static binding decides on its
%% own; otherwise the pool has to agree, which also covers a client coming back
%% after a restart with an address we no longer remember lending it.
entitled(Mac, Wanted, Subnet, State) ->
    case static_binding(Mac, Subnet) of
        #{ip := Wanted} ->
            {ok, leases(Subnet, State)};
        #{} ->
            no;
        undefined ->
            Ctx = lease_context(Subnet),
            case erldns_dhcp_leases:offer(Mac, Wanted, Ctx, leases(Subnet, State)) of
                {ok, Wanted, Leases} ->
                    {ok, erldns_dhcp_leases:commit(Mac, Wanted, Ctx, Leases)};
                _ ->
                    no
            end
    end.

address_for(Mac, Requested, Subnet, State) ->
    case static_binding(Mac, Subnet) of
        #{ip := Ip} ->
            {Ip, leases(Subnet, State)};
        undefined ->
            Ctx = lease_context(Subnet),
            case erldns_dhcp_leases:offer(Mac, Requested, Ctx, leases(Subnet, State)) of
                {ok, Ip, Leases} -> {Ip, Leases};
                none -> none
            end
    end.

static_binding(Mac, Subnet) ->
    erldns_lan_config:host_by_mac(Mac, Subnet).

%% One lease table per subnet, so two networks served through the same socket
%% cannot hand out each other's addresses.
leases(#{name := Name}, #state{leases = Tables}) ->
    maps:get(Name, Tables, erldns_dhcp_leases:new()).

store(#{name := Name}, Table, #state{leases = Tables} = State) ->
    State#state{leases = Tables#{Name => Table}}.

release(Mac, Subnet, State) ->
    store(Subnet, erldns_dhcp_leases:release(Mac, leases(Subnet, State)), State).

lease_context(#{hosts := Hosts, dhcp := Dhcp}) ->
    #{
        pool => maps:get(pool, Dhcp),
        reserved => [Ip || #{ip := Ip} <- Hosts],
        now => erlang:system_time(second),
        ttl => maps:get(lease_time, Dhcp)
    }.

requested(Request) ->
    case erldns_dhcp_package:get_option(requested_ip_address, Request) of
        undefined -> undefined;
        Int -> erldns_dhcp_package:int_to_ip(Int)
    end.

%% Replies

offer_for(Ip, Request, Subnet) ->
    Reply = erldns_dhcp_package:reply_to(Request),
    Offer = Reply#dhcp_package{
        message_type = offer, yiaddr = erldns_dhcp_package:ip_to_int(Ip)
    },
    erldns_dhcp_package:set_options(lease_options(Request, Subnet), Offer).

ack_for(Ip, Request, Subnet) ->
    Reply = erldns_dhcp_package:reply_to(Request),
    Ack = Reply#dhcp_package{message_type = ack, yiaddr = erldns_dhcp_package:ip_to_int(Ip)},
    erldns_dhcp_package:set_options(lease_options(Request, Subnet), Ack).

%% RFC 2131 §4.3.2: a DHCPNAK carries the server identifier and nothing else that
%% would look like configuration.
nak_for(Request, Subnet) ->
    Reply = erldns_dhcp_package:reply_to(Request),
    Nak = Reply#dhcp_package{message_type = nak, ciaddr = 0},
    erldns_dhcp_package:set_option(
        {dhcp_server_identifier, erldns_dhcp_package:ip_to_int(server_id(Subnet))}, Nak
    ).

lease_options(Request, #{dhcp := Dhcp} = Subnet) ->
    base_options(Subnet) ++
        [
            {ip_address_lease_time, maps:get(lease_time, Dhcp)},
            {renewal_time, maps:get(renewal_time, Dhcp)},
            {rebinding_time, maps:get(rebinding_time, Dhcp)}
        ] ++
        host_options(Request, Subnet) ++
        maps:get(options, Dhcp).

inform_options(#{dhcp := Dhcp} = Subnet) ->
    base_options(Subnet) ++ maps:get(options, Dhcp).

base_options(#{netmask := Mask, broadcast := Broadcast, router := Router, dns := Dns} = Config) ->
    #{domain := Domain, dhcp := #{server_id := ServerId}} = Config,
    [
        {dhcp_server_identifier, erldns_dhcp_package:ip_to_int(ServerId)},
        {subnet_mask, erldns_dhcp_package:ip_to_int(Mask)},
        {broadcast_address, erldns_dhcp_package:ip_to_int(Broadcast)},
        {domain_name, strip_dot(Domain)}
    ] ++
        [{router_address, [erldns_dhcp_package:ip_to_int(Router)]} || Router =/= undefined] ++
        [{domain_name_server, [erldns_dhcp_package:ip_to_int(D) || D <- Dns]} || Dns =/= []].

%% A statically bound client is told the name it has in the zone, so its own
%% hostname and its DNS record agree.
host_options(#dhcp_package{chaddr = Mac}, Subnet) ->
    case static_binding(Mac, Subnet) of
        #{name := Name, dhcp_options := Extra} -> [{hostname, Name} | Extra];
        undefined -> []
    end.

send(_, #state{socket = undefined}) ->
    ok;
send(Reply, #state{socket = Socket}) ->
    {Ip, Port} = erldns_dhcp_package:reply_destination(Reply),
    case gen_udp:send(Socket, Ip, Port, erldns_dhcp_package:encode(Reply)) of
        ok ->
            ok;
        {error, Reason} ->
            ?LOG_WARNING(
                #{what => dhcp_send_failed, to => Ip, reason => Reason}, ?LOG_META
            ),
            ok
    end.

server_id(#{dhcp := #{server_id := ServerId}}) ->
    ServerId.

strip_dot(Domain) ->
    string:trim(Domain, trailing, ".").
