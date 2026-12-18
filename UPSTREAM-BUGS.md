# Defects found in the upstream projects

Everything below was found while merging the two servers. Nothing here has been
reported upstream; the notes are kept so the fixes in this tree can be traced
back to what they fix.

Line numbers are from the checkouts this work started from: `dnsimple/erldns` at
`88b2f12` (v12.0.1) and `project-fifo/dhcp` at `c8ada11`. This tree is now on
erldns v13.5.3, where one of the two erldns notes no longer applies; the dhcp
checkout has not moved.

---

## project-fifo/dhcp

The code predates OTP 20. `dhcp_fsm` is a `gen_fsm`, deprecated since OTP 20 and
still shipped in OTP 28, so every one of its callbacks draws a deprecation
warning — fatal under the `warnings_as_errors` erldns compiles with — and every
module logs through `lager`, which erldns does not depend on. That is why none of
it was taken as it stands; the defects below are the ones that would still be
defects after a mechanical port.

Only `dhcp_package` was carried over into this tree, as
`src/dhcp/erldns_dhcp_package.erl`. The FSM and the dispatch server were
rewritten, so the defects in them are recorded here rather than fixed.

### 1. DHCPNAK is spelled two ways, so it is never sent

`dhcp_package.erl:894` registers the message type as `nck`:

```erlang
?MTYPE(nck,         6);
```

but `dhcp_package.erl:937` and `dhcp_fsm.erl:379` both match on `nack`:

```erlang
valid_reply(P = #dhcp_package{message_type = nack, options = Options}) ->
reply_addr(#dhcp_package{message_type = nack}) ->
```

Neither clause can ever match. A reply built as `{nck, Pkg}` — which is what
`dhcp_fsm:delegate/4` produces from a handler returning `nck` — falls through
`valid_reply/1` to the catch-all `false`, so `delegate/4` logs
`invalid reply package` and sends nothing.

The effect is not cosmetic: a DHCPNAK is how a server tells a client that the
address it is asking to renew is wrong. Without it a client that moved networks,
or whose lease was reassigned, retries until its lease expires instead of
restarting discovery immediately.

The dead `reply_addr/1` clause has a second effect. RFC 2131 §4.3.2 requires a
DHCPNAK to be broadcast, because the client's own address is what is being
rejected; with that clause unreachable a NAK with a non-zero `ciaddr` would be
unicast to the address the client is being told not to use.

*Fixed here:* one spelling, `nak`, as RFC 2131 names the message, and
`reply_destination/1` broadcasts it.

Upstream, aligning the two dead clauses to `nck` would restore the behaviour
without touching anything published. Renaming to `nak` instead, which is what
the patches accompanying these notes do, also changes the exported
`message_type()` and the `dhcp_handler` `request/3` callback spec, so a handler
module returning `{ok, {nck, ReplyPkg}, State}` has to be updated. Nothing
warns: the guard in `dhcp_fsm:delegate/4` sits in a `case` with no catch-all, so
an unrenamed handler fails with `case_clause`.

### 2. `handler_state` is overwritten with the whole FSM state

`dhcp_fsm.erl:165`, `dhcp_fsm.erl:169` and `dhcp_fsm.erl:211`:

```erlang
case delegate(request, Pkg, State) of
    {ok, RPkg, State1} ->
        ...
        {next_state, bound, State#state{last=current_time(),
                                        handler_state = State1}, ...}
```

`delegate/4` returns `{ok, R, State#state{handler_state = S1, ...}}` — its third
element is the complete `#state{}` record, not the handler's state. The
`initial/2` clause uses it correctly, as the new FSM state; `offered/2` and
`bound/2` store it in the `handler_state` field instead.

From then on the callback module is handed a `#state{}` record where it expects
its own state, on every subsequent call for that client. Any handler that
pattern matches its own state — which is to say any handler that keeps state at
all — crashes on the second exchange. It survives testing because the common
path is DISCOVER/OFFER/REQUEST/ACK, where `initial/2` runs first and the client
is bound before `offered/2` gets a second packet.

### 3. Lease time in seconds used as a millisecond timeout

`dhcp_fsm.erl:211`:

```erlang
Timeout = dhcp_package:get_option(ip_address_lease_time, RPkg),
{next_state, bound, State#state{...}, Timeout};
```

Every other timeout in the module goes through `?S(S)`, defined as `(1000*S)`.
This one does not, so a 12-hour lease (43200) becomes a 43-second FSM timeout.
The FSM stops, its entry in the session table goes stale, and the client's next
renewal takes the slow path.

The same expression has a second problem: `get_option/2` returns `undefined` when
the option is absent, and `?S(undefined)` is `1000 * undefined`, a `badarith`.
`initial/2` avoids it by passing a default into `delegate/4`; `bound/2` does not.

### 4. `match_opts/2` recurses into `match_fields/2`

`dhcp_server.erl:220`:

```erlang
match_opts(P, [{O, V} | Fs]) ->
    (dhcp_package:get_option(O, P) =:= V) andalso
        match_fields(P, Fs);
```

The tail should go back to `match_opts/2`. As written, the second and later
options in a handler's match specification are looked up with
`dhcp_package:get_field/2` instead of `get_option/2`. `get_field/2` has no
clause for an option name, so a handler registered with two or more option
matches fails with a `function_clause` inside the server process the first time
a packet reaches it.

### 5. Requests from relay agents are dropped

`dhcp_server.erl:132`:

```erlang
handle_info({udp, Socket, _IP, 68, Packet}, ...)
```

The source port is matched as a literal 68. A DHCP relay agent forwards from
port 67, not 68 (RFC 2131 §4.1), so every relayed request falls through to the
catch-all `handle_info/2` clause and is silently discarded. The server only
works on the same broadcast domain as its clients, with no log line saying why.

*Fixed here:* the source port is not matched.

### 6. A malformed packet kills the server

`dhcp_package.erl:837`:

```erlang
decode_options(<<99:8, 130:8, 83:8, 99:8, Opts/binary>>) ->
    lists:sort(decode_options(Opts, [])).
```

There is no second clause. A BOOTP packet without the DHCP magic cookie — which
is legal BOOTP, and is also what any stray datagram on port 67 looks like —
raises `function_clause`. `decode_type/2` has the same shape: a truncated option
whose length byte claims more bytes than are present matches no clause.

`decode/1`'s own catch-all clause only covers a header that is too short, and
`dhcp_server:handle_info/2` does not catch anything, so the exception kills the
`gen_server` that owns the UDP socket. `dhcp_sup` restarts it, but the socket is
gone with the old process and every client in flight loses its session, since
the session table dies with the table owner. One unsolicited datagram per
restart is enough to keep the server down.

*Fixed here:* `decode/1` returns `{error, Reason}` for anything it cannot parse,
including a missing magic cookie, and never raises.

### 7. `encode_string/2` has no clause for a full field

`dhcp_package.erl:562`:

```erlang
encode_string(B, Max) ->
    case byte_size(B) of
        L when L < Max ->
            ...
    end.
```

`sname` is a 64-byte field and `file` is 128. A value that exactly fills its
field, or overflows it, raises `case_clause` during encoding. Reachable from a
handler that sets either field, and from PXE configurations, where a 128-byte
boot file name is not unusual.

*Fixed here:* longer values are truncated to fit with a terminating NUL.

### 8. Smaller things

- `dhcp_package.erl:165` — `-spec encode(Message::dhcp_package()) -> binary()`,
  but the function returns `{ok, Binary}`. Dialyzer catches this; the project
  does not run it in CI.
- `dhcp_package.erl:202` — `clone/1` resets `flags` to `[]`. RFC 2131 §4.1
  requires the BROADCAST flag to be echoed in the reply. It happens to work
  because `reply_addr/1` broadcasts DHCPOFFERs anyway, but an ACK to a renewing
  client with the flag set is unicast to an address it cannot yet receive on.
- `dhcp_server.erl:239` — sessions are inserted into a `bag` table and never
  deleted. The table grows for the lifetime of the node. Worse, a client that
  retries with the same transaction id after its FSM has exited gets a second
  `{ID, Pid}` row, and `handle_info/2` matches only the single-row shape
  `{[{ID, Pid}], _}`. With two rows the `case` falls to `_ -> ok`, and that
  client is silently ignored for as long as it keeps that transaction id.
- `dhcp_fsm.erl:355` — when `valid_reply/1` is false, the inner `case` evaluates
  to whatever `lager:error/2` returns, which is `ok`. The caller treats it as an
  error term and logs `callback module returned ok`.
- `dhcp_package.erl:524` — `decode_htype/1` covers types 1..33 and raises on
  anything else, which a client is free to send.
- `dhcp.app.src` — two `{env, ...}` keys, the second one empty. Which of the two
  the application controller keeps is not something to rely on; the three
  documented timeouts may never be readable.

---

## dnsimple/erldns

erldns is in much better shape — it has tests, Dialyzer and a linter in CI — so
these are two documentation and design gaps rather than a list of defects.

### 1. The suspend example in `erldns_pipeline` has the wrong arity — fixed upstream

Fixed since this was written: the example reads `fun(M, _O)` as of v13, so there
is nothing left to do here. The note is kept for the record.

`src/pipes/erldns_pipeline.erl:67`, in the module documentation:

```erlang
AsyncFun = fun(M, _O, _Ctx) ->
    %% This runs in the async pool, blocking is OK here
    resolve_external(M)
end,
{suspend, Msg, Opts, AsyncFun}
```

`do_call/3` at line 458 accepts the suspend tuple only under
`is_function(AsyncFun, 2)`:

```erlang
{suspend, #dns_message{} = Msg1, #{} = Opts1, AsyncFun} when is_function(AsyncFun, 2) ->
```

A pipe written from the documented example takes three arguments and so does not
match. The tuple falls through to the `Other ->` branch, which logs
`pipe_failed_with_invalid_return`, emits a telemetry event, and then *continues
the pipeline with the original message*. The pipe appears to run and does
nothing, rather than failing — the expensive kind of documentation bug.
`execute_work/4` at line 514 has the same arity-2 guard for a pipe that suspends
again.

The type is right (`pipefun() :: fun((dns:message(), opts()) -> return())`); only
the example was wrong.

### 2. `erldns_resolver_recursive` is a stub, and does not say so where it counts

Still the case in v13.5.3.

`src/pipes/erldns_resolver_recursive.erl` is nineteen lines that set `ra = false`.
Its own moduledoc is honest about this. But it sits in the default pipeline in
`erldns.example.config` between the packet cache and the resolver, in the
position a recursive resolver would occupy, under a name that reads as one.

Anyone assembling a server for a local network from the example configuration
gets a pipeline that looks complete and answers REFUSED for everything outside
its own zones. This is a naming and documentation problem rather than a code
defect, but it is the one that cost the most time here.

`src/pipes/erldns_forwarder.erl` in this tree fills the gap by forwarding, which
is what a local network needs; iterating from the root servers is a separate
piece of work.
