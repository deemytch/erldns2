-module(erldns_lan).
-moduledoc """
The short LAN configuration: one file of tuples describing a local network.

A small network does not need a zone file per direction and a second daemon to
hand out the same addresses over DHCP. This reads a list of `{Name, Ip, Mac}`
tuples plus a block of defaults and derives all of it: the forward zone, the
reverse zones, and the static DHCP bindings.

## Configuration

```erlang
{erldns, [
    {lan, #{file => "priv/lan.config"}}
]}
```

The value may also be a bare path, or a map carrying `defaults` and `hosts`
inline. It is read after the native `zones` configuration, so hand-written zones
always win; see `m:erldns_lan_zones`. See `docs/lan.md` for the file format.

Files named by `include` are re-read on their own, without a reload call: the
file set, sizes and modification times are checked every `watch` milliseconds,
five seconds by default, and the zones are rebuilt only when something changed.
""".

-behaviour(gen_server).

-include_lib("kernel/include/logger.hrl").

-export([lan/0, config/0, subnets/0, subnet_for/1, hosts/0, reload/0, reload/1]).
-export([start_link/0, init/1, handle_call/3, handle_cast/2, handle_info/2, terminate/2]).

-define(LOG_META, #{domain => [erldns, lan]}).

-doc "Every subnet with the files it came from, or `disabled` when none is configured.".
-spec lan() -> disabled | erldns_lan_config:lan().
lan() ->
    persistent_term:get(?MODULE, disabled).

-doc "The primary subnet, the one described by `defaults` and `hosts`.".
-spec config() -> disabled | erldns_lan_config:config().
config() ->
    case lan() of
        disabled -> disabled;
        Lan -> erldns_lan_config:primary(Lan)
    end.

-doc "Every configured subnet, the primary one first.".
-spec subnets() -> [erldns_lan_config:config()].
subnets() ->
    case lan() of
        disabled -> [];
        Lan -> erldns_lan_config:subnets(Lan)
    end.

-doc "The subnet holding an address, as used to place a relayed DHCP request.".
-spec subnet_for(erldns_lan_config:ip()) -> undefined | erldns_lan_config:config().
subnet_for(Ip) ->
    case lan() of
        disabled -> undefined;
        Lan -> erldns_lan_config:subnet_for(Ip, Lan)
    end.

-doc "The hosts of every subnet, as expanded from the short form.".
-spec hosts() -> [erldns_lan_config:host()].
hosts() ->
    lists:append([H || #{hosts := H} <- subnets()]).

-doc "Re-read the configuration file and reinstall the generated zones.".
-spec reload() -> {ok, non_neg_integer()} | {error, term()}.
reload() ->
    reload(application:get_env(erldns, lan, undefined)).

-doc "Reload from an explicit source, see `m:erldns_lan_config`.".
-spec reload(undefined | file:name_all() | map()) -> {ok, non_neg_integer()} | {error, term()}.
reload(Source) ->
    gen_server:call(?MODULE, {reload, Source}, timer:seconds(30)).

-doc false.
-spec start_link() -> gen_server:start_ret().
start_link() ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, noargs, [{hibernate_after, 0}]).

-doc false.
-spec init(noargs) -> {ok, map()}.
init(noargs) ->
    %% A broken lan.config should stop the boot the same way a broken zone does,
    %% so this is deliberately not caught.
    {_, Lan} = apply_config(erldns_lan_config:load()),
    {ok, watch(#{lan => Lan, timer => undefined})}.

-doc false.
-spec handle_call(dynamic(), gen_server:from(), dynamic()) -> {reply, dynamic(), dynamic()}.
handle_call({reload, Source}, _From, State) ->
    case reload_config(Source, State) of
        {ok, Count, NewState} -> {reply, {ok, Count}, NewState};
        {error, Reason} -> {reply, {error, Reason}, State}
    end;
handle_call(Call, From, State) ->
    ?LOG_INFO(#{what => unexpected_call, from => From, call => Call}, ?LOG_META),
    {reply, not_implemented, State}.

-doc false.
-spec handle_cast(dynamic(), dynamic()) -> {noreply, dynamic()}.
handle_cast(Cast, State) ->
    ?LOG_INFO(#{what => unexpected_cast, cast => Cast}, ?LOG_META),
    {noreply, State}.

-doc false.
-spec handle_info(dynamic(), dynamic()) -> {noreply, dynamic()}.
handle_info(watch, #{lan := Lan} = State) ->
    %% A failed re-read keeps the zones that are already installed; the next tick
    %% tries again, so fixing the file is enough to recover.
    case Lan =/= disabled andalso erldns_lan_config:changed(Lan) of
        true ->
            Source = application:get_env(erldns, lan, undefined),
            case reload_config(Source, State) of
                {ok, Count, NewState} ->
                    ?LOG_INFO(#{what => lan_files_changed, zones => Count}, ?LOG_META),
                    {noreply, NewState};
                {error, _} ->
                    {noreply, watch(State)}
            end;
        false ->
            {noreply, watch(State)}
    end;
handle_info(Info, State) ->
    ?LOG_INFO(#{what => unexpected_info, info => Info}, ?LOG_META),
    {noreply, State}.

-doc false.
-spec terminate(term(), dynamic()) -> term().
terminate(_, _) ->
    _ = erldns_lan_zones:forget(),
    persistent_term:erase(?MODULE).

reload_config(Source, State) ->
    try erldns_lan_config:load(Source) of
        Loaded ->
            {Count, Lan} = apply_config(Loaded),
            {ok, Count, watch(State#{lan := Lan})}
    catch
        error:Reason ->
            ?LOG_ERROR(#{what => lan_reload_failed, reason => Reason}, ?LOG_META),
            {error, Reason}
    end.

%% The configuration is read on the hot path of every DHCP packet, so it lives in
%% a persistent term rather than behind a call to this process.
apply_config(disabled) ->
    persistent_term:erase(?MODULE),
    {0, disabled};
apply_config(Lan) ->
    persistent_term:put(?MODULE, Lan),
    {erldns_lan_zones:install(Lan), Lan}.

watch(#{lan := Lan, timer := Timer} = State) ->
    _ = Timer =:= undefined orelse erlang:cancel_timer(Timer),
    case Lan =/= disabled andalso erldns_lan_config:watch(Lan) of
        false -> State#{timer := undefined};
        Interval -> State#{timer := erlang:send_after(Interval, self(), watch)}
    end.
