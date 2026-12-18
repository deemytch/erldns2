-ifndef('ERLDNS_DHCP_H').
-define('ERLDNS_DHCP_H', ok).

%% BOOTP/DHCP message, RFC 2131 §2. Addresses are kept as 32-bit integers on the
%% wire side and converted at the edges; the option list carries decoded values
%% keyed by the names in the table in `erldns_dhcp_package'.

-type dhcp_op() :: request | reply.
-type dhcp_htype() :: ethernet | ieee802 | atom().
-type dhcp_int32() :: 0..16#FFFFFFFF.
-type dhcp_short() :: 0..16#FFFF.
-type dhcp_ip() :: dhcp_int32().
-type dhcp_mac() :: {byte(), byte(), byte(), byte(), byte(), byte()}.
-type dhcp_flags() :: [broadcast].
-type dhcp_option() :: {atom(), dynamic()}.
-type dhcp_message_type() ::
    discover | offer | request | decline | ack | nak | release | inform | force_renew.

-record(dhcp_package, {
    op = request :: dhcp_op(),
    htype = ethernet :: dhcp_htype(),
    hlen = 0 :: byte(),
    hops = 0 :: byte(),
    xid = 0 :: dhcp_int32(),
    secs = 0 :: dhcp_short(),
    flags = [] :: dhcp_flags(),
    ciaddr = 0 :: dhcp_ip(),
    yiaddr = 0 :: dhcp_ip(),
    siaddr = 0 :: dhcp_ip(),
    giaddr = 0 :: dhcp_ip(),
    chaddr = {0, 0, 0, 0, 0, 0} :: dhcp_mac(),
    sname = <<>> :: binary(),
    file = <<>> :: binary(),
    options = [] :: [dhcp_option()],
    message_type = ack :: undefined | dhcp_message_type()
}).

-endif.
