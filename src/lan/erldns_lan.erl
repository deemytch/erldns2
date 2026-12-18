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
""".

-behaviour(gen_server).

-include_lib("kernel/include/logger.hrl").

-export([config/0, hosts/0, reload/0, reload/1]).
-export([start_link/0, init/1, handle_call/3, handle_cast/2, terminate/2]).

-define(LOG_META, #{domain => [erldns, lan]}).

-doc "The expanded LAN configuration, or `disabled` when none is configured.".
-spec config() -> disabled | erldns_lan_config:config().
config() ->
    persistent_term:get(?MODULE, disabled).

-doc "The hosts of the LAN, as expanded from the short form.".
-spec hosts() -> [erldns_lan_config:host()].
hosts() ->
    case config() of
        disabled -> [];
        #{hosts := Hosts} -> Hosts
    end.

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
-spec init(noargs) -> {ok, disabled | erldns_lan_config:config()}.
init(noargs) ->
    %% A broken lan.config should stop the boot the same way a broken zone does,
    %% so this is deliberately not caught.
    {_, State} = apply_config(erldns_lan_config:load()),
    {ok, State}.

-doc false.
-spec handle_call(dynamic(), gen_server:from(), dynamic()) -> {reply, dynamic(), dynamic()}.
handle_call({reload, Source}, _From, State) ->
    try erldns_lan_config:load(Source) of
        Config ->
            {Count, NewState} = apply_config(Config),
            {reply, {ok, Count}, NewState}
    catch
        error:Reason ->
            ?LOG_ERROR(#{what => lan_reload_failed, reason => Reason}, ?LOG_META),
            {reply, {error, Reason}, State}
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
-spec terminate(term(), dynamic()) -> term().
terminate(_, _) ->
    persistent_term:erase(?MODULE).

%% The configuration is read on the hot path of every DHCP packet, so it lives in
%% a persistent term rather than behind a call to this process.
apply_config(disabled) ->
    persistent_term:erase(?MODULE),
    {0, disabled};
apply_config(Config) ->
    persistent_term:put(?MODULE, Config),
    {erldns_lan_zones:install(Config), Config}.
