-ifndef('ERLDNS_DHCP_H').
-define('ERLDNS_DHCP_H', ok).

%% BOOTP/DHCP message, RFC 2131 §2. Addresses are kept as 32-bit integers on the
%% wire side and converted at the edges; the option list carries decoded values
%% keyed by the names in the table in `erldns_dhcp_package'. The field types are
%% defined and exported there, so that this header declares none of its own.

-record(dhcp_package, {
    op = request :: erldns_dhcp_package:op(),
    htype = ethernet :: erldns_dhcp_package:htype(),
    hlen = 0 :: byte(),
    hops = 0 :: byte(),
    xid = 0 :: erldns_dhcp_package:int32(),
    secs = 0 :: erldns_dhcp_package:short(),
    flags = [] :: erldns_dhcp_package:flags(),
    ciaddr = 0 :: erldns_dhcp_package:ip(),
    yiaddr = 0 :: erldns_dhcp_package:ip(),
    siaddr = 0 :: erldns_dhcp_package:ip(),
    giaddr = 0 :: erldns_dhcp_package:ip(),
    chaddr = {0, 0, 0, 0, 0, 0} :: erldns_dhcp_package:mac(),
    sname = <<>> :: binary(),
    file = <<>> :: binary(),
    options = [] :: [erldns_dhcp_package:option()],
    message_type = ack :: undefined | erldns_dhcp_package:message_type()
}).

-endif.
