-module(erldns_forwarder).
-moduledoc """
Recursive service for the LAN, by forwarding.

`m:erldns_resolver_recursive` is a stub that only clears the RA bit: `erldns` has
no recursion. This pipe gives the same server the other half of what a local
network needs, by sending anything outside the zones it is authoritative for to
the upstream resolvers named in the LAN configuration and returning their answer.

That is forwarding, not iteration from the root servers. For a network of this
size it is also the right shape: the upstream resolver already has a warm cache
and the LAN gets one address to point everything at.

## Configuration

Replace the stub in the pipeline and name the resolvers in `lan.config`:

```erlang
{erldns, [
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
]}
```

```erlang
{defaults, [{forwarders, ["1.1.1.1", "9.9.9.9"]}]}.
```

With no `forwarders` the pipe disables itself and the server stays purely
authoritative.
""".

-behaviour(erldns_pipeline).

-include_lib("dns_erlang/include/dns.hrl").
-include_lib("kernel/include/logger.hrl").
-include_lib("erldns/include/erldns.hrl").

-export([deps/0, prepare/1, call/2]).
-export([start_link/0]).

-define(LOG_META, #{domain => [erldns, pipeline, forwarder]}).
-define(CACHE, erldns_forwarder_cache).
-define(DEFAULT_TIMEOUT, 2000).
-define(DEFAULT_CACHE_TTL, 30).
%% RFC 8305 §3 and common practice: big enough to avoid most truncation, small
%% enough to stay under the usual path MTU.
-define(EDNS_PAYLOAD, 1232).

-doc "`c:erldns_pipeline:deps/0` callback.".
-spec deps() -> erldns_pipeline:deps().
deps() ->
    #{prerequisites => [erldns_edns, erldns_questions], dependents => [erldns_resolver]}.

-doc "`c:erldns_pipeline:prepare/1` callback.".
-spec prepare(erldns_pipeline:opts()) -> disabled | erldns_pipeline:opts().
prepare(Opts) ->
    case forwarders() of
        [] -> disabled;
        _ -> Opts#{?MODULE => cache_ttl() > 0}
    end.

-doc "`c:erldns_pipeline:call/2` callback.".
-spec call(dns:message(), erldns_pipeline:opts()) -> erldns_pipeline:return().
call(#dns_message{rd = true} = Msg, #{resolved := false} = Opts) ->
    #{query_labels := Labels, query_type := Type} = Opts,
    case erldns_zone_cache:get_authoritative_zone(Labels, Type) of
        #zone{} ->
            %% Ours to answer; the resolver behind us does that.
            Msg;
        _ ->
            maybe_forward(Msg, Opts)
    end;
call(Msg, _) ->
    Msg.

maybe_forward(#dns_message{questions = Questions} = Msg, Opts) ->
    case cache_get(Questions, Opts) of
        #dns_message{} = Cached ->
            {merge(Msg, Cached), Opts#{resolved => true}};
        miss ->
            %% Talking to an upstream resolver blocks, so it happens in the
            %% pipeline's async pool rather than on a listener worker.
            {suspend, Msg, Opts, fun forward/2}
    end.

forward(#dns_message{questions = Questions} = Msg, Opts) ->
    case resolve(Questions, forwarders()) of
        {ok, Reply} ->
            cache_put(Questions, Reply, Opts),
            {merge(Msg, Reply), Opts#{resolved => true}};
        error ->
            {Msg#dns_message{ra = true, rc = ?DNS_RCODE_SERVFAIL}, Opts#{resolved => true}}
    end.

%% Keep our own id, question and EDNS record, and take the answer from upstream.
%% Their OPT record describes their transport, not ours; ours is whatever
%% `m:erldns_edns' left in the additional section.
merge(#dns_message{} = Msg, #dns_message{} = Reply) ->
    Msg#dns_message{
        aa = false,
        ra = true,
        tc = Reply#dns_message.tc,
        rc = Reply#dns_message.rc,
        answers = Reply#dns_message.answers,
        authority = Reply#dns_message.authority,
        additional =
            [R || R <- Reply#dns_message.additional, not is_record(R, dns_optrr)] ++
                [R || R <- Msg#dns_message.additional, is_record(R, dns_optrr)]
    }.

%% Upstream

resolve(_, []) ->
    error;
resolve(Questions, [{Ip, Port} | Rest]) ->
    Query = #dns_message{
        id = dns:random_id(),
        rd = true,
        qc = length(Questions),
        questions = Questions,
        adc = 1,
        additional = [#dns_optrr{udp_payload_size = ?EDNS_PAYLOAD}]
    },
    case ask(Query, Ip, Port) of
        {ok, #dns_message{tc = true}} ->
            case ask_tcp(Query, Ip, Port) of
                {ok, Reply} -> {ok, Reply};
                error -> resolve(Questions, Rest)
            end;
        {ok, Reply} ->
            {ok, Reply};
        error ->
            resolve(Questions, Rest)
    end.

ask(Query, Ip, Port) ->
    Family = family(Ip),
    case gen_udp:open(0, [binary, Family, {active, false}]) of
        {ok, Socket} ->
            try
                ok = gen_udp:send(Socket, Ip, Port, dns:encode_message(Query)),
                receive_udp(Socket, Query)
            catch
                Class:Reason ->
                    log_failure(Ip, {Class, Reason}),
                    error
            after
                gen_udp:close(Socket)
            end;
        {error, Reason} ->
            log_failure(Ip, Reason),
            error
    end.

receive_udp(Socket, #dns_message{id = Id}) ->
    case gen_udp:recv(Socket, 0, timeout()) of
        {ok, {_, _, Packet}} ->
            case dns:decode_message(Packet) of
                #dns_message{id = Id} = Reply -> {ok, Reply};
                _ -> error
            end;
        {error, Reason} ->
            log_failure(Socket, Reason),
            error
    end.

ask_tcp(Query, Ip, Port) ->
    Packet = dns:encode_message(Query),
    Opts = [binary, family(Ip), {active, false}, {packet, 2}],
    case gen_tcp:connect(Ip, Port, Opts, timeout()) of
        {ok, Socket} ->
            try
                ok = gen_tcp:send(Socket, Packet),
                case gen_tcp:recv(Socket, 0, timeout()) of
                    {ok, Response} -> {ok, dns:decode_message(Response)};
                    {error, _} -> error
                end
            catch
                _:_ -> error
            after
                gen_tcp:close(Socket)
            end;
        {error, Reason} ->
            log_failure(Ip, Reason),
            error
    end.

family(Ip) when tuple_size(Ip) =:= 4 -> inet;
family(_) -> inet6.

log_failure(Where, Reason) ->
    ?LOG_WARNING(#{what => forwarder_failed, upstream => Where, reason => Reason}, ?LOG_META).

%% Cache. Same shape as `m:erldns_packet_cache', which does not take these
%% responses because they are not authoritative.

-doc false.
-spec start_link() -> ignore | gen_server:start_ret().
start_link() ->
    case {forwarders(), cache_ttl()} of
        {[], _} ->
            ignore;
        {_, 0} ->
            ignore;
        {_, Ttl} ->
            segmented_cache:start_link(?CACHE, #{
                prefix => [erldns, pipeline, forwarder],
                scope => erldns,
                segment_num => 3,
                ttl => {seconds, max(1, Ttl div 3)}
            })
    end.

cache_get(Questions, #{?MODULE := true}) ->
    case segmented_cache:get_entry(?CACHE, Questions) of
        #dns_message{} = Msg -> Msg;
        not_found -> miss
    end;
cache_get(_, _) ->
    miss.

cache_put(Questions, Reply, #{?MODULE := true}) ->
    segmented_cache:put_entry(?CACHE, Questions, Reply),
    ok;
cache_put(_, _, _) ->
    ok.

%% Settings

forwarders() ->
    case erldns_lan:config() of
        #{forwarders := Forwarders} -> Forwarders;
        disabled -> []
    end.

timeout() ->
    setting(forwarder_timeout, ?DEFAULT_TIMEOUT).

cache_ttl() ->
    setting(forwarder_cache_ttl, ?DEFAULT_CACHE_TTL).

setting(Key, Default) ->
    case application:get_env(erldns, Key) of
        {ok, Value} when is_integer(Value), Value >= 0 -> Value;
        _ -> Default
    end.
