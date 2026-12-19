-module(erldns_dhcp).
-moduledoc """
DHCP for the network described by the short LAN configuration.

Started only when that configuration asks for it, which it does by default as
soon as a host carries a hardware address or a pool is declared. Without a
`lan` configuration nothing here runs and `erldns` is the authoritative DNS
server it has always been.

See `m:erldns_dhcp_server` for what is served and `docs/lan.md` for the settings.
""".

-behaviour(supervisor).

-export([start_link/0, init/1]).

-doc false.
-spec start_link() -> supervisor:startlink_ret().
start_link() ->
    supervisor:start_link({local, ?MODULE}, ?MODULE, noargs).

-doc false.
-spec init(noargs) -> {ok, {supervisor:sup_flags(), [supervisor:child_spec()]}}.
init(noargs) ->
    SupFlags = #{strategy => one_for_one, intensity => 5, period => 10},
    {ok, {SupFlags, children(erldns_lan:subnets())}}.

children(Subnets) ->
    case [S || #{dhcp := #{enabled := true}} = S <- Subnets] of
        [] ->
            [];
        [_ | _] ->
            [
                #{
                    id => erldns_dhcp_server,
                    start => {erldns_dhcp_server, start_link, []},
                    type => worker
                }
            ]
    end.
