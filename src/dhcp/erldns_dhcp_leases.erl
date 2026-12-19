-module(erldns_dhcp_leases).
-moduledoc """
Dynamic address leases, keyed by hardware address.

A network of this size does not need an on-disk lease database: leases live in
a map in the server process, and a client that asks again after a restart is
simply given an address again. Static bindings from the LAN configuration are
not leases and never appear here; they are only passed in as reserved addresses
so the pool does not hand them out twice.

Allocation is sticky. A client that had an address keeps being offered the same
one for as long as nobody else holds it, which is what makes addresses look
stable across reboots without writing anything down.
""".

-export([new/0, find/2, offer/4, commit/4, release/2, decline/3, purge/2, to_list/1]).

-export_type([table/0, lease/0, context/0, ip/0, mac/0]).

-type ip() :: inet:ip4_address().
-type mac() :: erldns_lan_config:mac().

-doc "One dynamic lease. `expires` is an absolute monotonic-free system time in seconds.".
-type lease() :: #{ip := ip(), expires := integer(), state := offered | bound}.

-doc "The whole lease table, plus the addresses clients have reported as already in use.".
-type table() :: #{leases := #{mac() => lease()}, declined := #{ip() => integer()}}.

-doc "What allocation needs to know about the network: the pool, the static addresses, the time.".
-type context() :: #{
    pool := undefined | {ip(), ip()},
    reserved := [ip()],
    now := integer(),
    ttl := pos_integer()
}.

-doc "An empty lease table.".
-spec new() -> table().
new() ->
    #{leases => #{}, declined => #{}}.

-doc "The lease held by a hardware address, if any.".
-spec find(mac(), table()) -> undefined | lease().
find(Mac, #{leases := Leases}) ->
    maps:get(Mac, Leases, undefined).

-doc """
Pick an address for a client and record it as offered.

`Requested` is the address the client asked for, honoured when it is free.
Returns `none` when the pool is absent or exhausted.
""".
-spec offer(mac(), undefined | ip(), context(), table()) -> {ok, ip(), table()} | none.
offer(_, _, #{pool := undefined}, _) ->
    none;
offer(Mac, Requested, #{now := Now, ttl := Ttl} = Ctx, Table0) ->
    Table = purge(Now, Table0),
    case candidate(Mac, Requested, Ctx, Table) of
        none ->
            none;
        Ip ->
            %% Offered leases get the same lifetime as bound ones: a client that
            %% never sends the REQUEST is rare, and holding the address until it
            %% expires is better than offering it to two clients at once.
            {ok, Ip, put_lease(Mac, Ip, offered, Now + Ttl, Table)}
    end.

-doc "Turn an offer into a binding with the real lease time.".
-spec commit(mac(), ip(), context(), table()) -> table().
commit(Mac, Ip, #{now := Now, ttl := Ttl}, Table) ->
    put_lease(Mac, Ip, bound, Now + Ttl, Table).

-doc "Give an address back to the pool.".
-spec release(mac(), table()) -> table().
release(Mac, #{leases := Leases} = Table) ->
    Table#{leases := maps:remove(Mac, Leases)}.

-doc """
Note that a client found the address already in use and stop offering it.

RFC 2131 §4.3.3 leaves the hold time to the implementation; an hour is long
enough to outlast whatever squatter caused the DHCPDECLINE and short enough
that a typo in the static bindings does not cost the address permanently.
""".
-spec decline(ip(), integer(), table()) -> table().
decline(Ip, Now, #{declined := Declined} = Table) ->
    Released = release_ip(Ip, Table),
    Released#{declined := Declined#{Ip => Now + 3600}}.

-doc "Drop expired leases and expired declines.".
-spec purge(integer(), table()) -> table().
purge(Now, #{leases := Leases, declined := Declined}) ->
    #{
        leases => maps:filter(fun(_, #{expires := E}) -> E > Now end, Leases),
        declined => maps:filter(fun(_, E) -> E > Now end, Declined)
    }.

-doc "The current leases, for logging and for the admin API.".
-spec to_list(table()) -> [{mac(), lease()}].
to_list(#{leases := Leases}) ->
    lists:sort(maps:to_list(Leases)).

%% Allocation

candidate(Mac, Requested, Ctx, Table) ->
    Own = find(Mac, Table),
    Sticky = own_ip(Own),
    First = [Ip || Ip <- [Sticky, Requested], Ip =/= undefined, usable(Ip, Mac, Ctx, Table)],
    case First of
        [Ip | _] -> Ip;
        [] -> scan(Ctx, Mac, Table)
    end.

own_ip(undefined) -> undefined;
own_ip(#{ip := Ip}) -> Ip.

scan(#{pool := {First, Last}} = Ctx, Mac, Table) ->
    scan(to_int(First), to_int(Last), Ctx, Mac, Table).

scan(Current, Last, _, _, _) when Current > Last ->
    none;
scan(Current, Last, Ctx, Mac, Table) ->
    Ip = to_ip(Current),
    case usable(Ip, Mac, Ctx, Table) of
        true -> Ip;
        false -> scan(Current + 1, Last, Ctx, Mac, Table)
    end.

usable(Ip, Mac, #{pool := {First, Last}, reserved := Reserved}, Table) ->
    in_range(Ip, First, Last) andalso
        not lists:member(Ip, Reserved) andalso
        not is_map_key(Ip, maps:get(declined, Table)) andalso
        not held_by_other(Ip, Mac, Table).

in_range(Ip, First, Last) ->
    Int = to_int(Ip),
    to_int(First) =< Int andalso Int =< to_int(Last).

held_by_other(Ip, Mac, #{leases := Leases}) ->
    maps:size(maps:filter(fun(M, #{ip := I}) -> I =:= Ip andalso M =/= Mac end, Leases)) > 0.

put_lease(Mac, Ip, State, Expires, #{leases := Leases} = Table) ->
    Table#{leases := Leases#{Mac => #{ip => Ip, expires => Expires, state => State}}}.

release_ip(Ip, #{leases := Leases} = Table) ->
    Table#{leases := maps:filter(fun(_, #{ip := I}) -> I =/= Ip end, Leases)}.

to_int({A, B, C, D}) ->
    (A bsl 24) bor (B bsl 16) bor (C bsl 8) bor D.

to_ip(Int) ->
    {(Int bsr 24) band 255, (Int bsr 16) band 255, (Int bsr 8) band 255, Int band 255}.
