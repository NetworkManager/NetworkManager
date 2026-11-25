/*
 * Tests for DHCP4 Client Probes
 */

#undef NDEBUG
#include <assert.h>
#include <c-stdaux.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include "n-dhcp4.h"
#include "n-dhcp4-private.h"
#include "test.h"
#include "util/link.h"
#include "util/netns.h"

static void test_poll(int fd) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        int r;

        r = poll(&pfd, 1, -1);
        c_assert(r == 1);
        c_assert(pfd.revents == POLLIN);
}

static void test_send_reply(NDhcp4SConnection *connection,
                            NDhcp4Incoming *request_in,
                            uint8_t type,
                            const struct in_addr *addr_server,
                            const struct in_addr *addr_client,
                            uint8_t n_lifetime) {
        _c_cleanup_(n_dhcp4_outgoing_freep) NDhcp4Outgoing *reply_out = NULL;
        NDhcp4Header *request = n_dhcp4_incoming_get_header(request_in);
        NDhcp4Header *reply;
        uint32_t lifetime = htonl(60);
        int r;

        r = n_dhcp4_outgoing_new(&reply_out, 0, 0);
        c_assert(!r);

        reply = n_dhcp4_outgoing_get_header(reply_out);
        reply->op = N_DHCP4_OP_BOOTREPLY;
        reply->htype = request->htype;
        reply->hlen = request->hlen;
        reply->xid = request->xid;
        reply->yiaddr = addr_client->s_addr;
        memcpy(reply->chaddr, request->chaddr, request->hlen);

        r = n_dhcp4_outgoing_append(reply_out, N_DHCP4_OPTION_MESSAGE_TYPE, &type, sizeof(type));
        c_assert(!r);

        r = n_dhcp4_outgoing_append_server_identifier(reply_out, *addr_server);
        c_assert(!r);

        r = n_dhcp4_outgoing_append(reply_out, N_DHCP4_OPTION_IP_ADDRESS_LEASE_TIME, &lifetime, n_lifetime);
        c_assert(!r);

        r = n_dhcp4_s_connection_send_reply(connection, addr_server, reply_out);
        c_assert(!r);
}

/*
 * An OFFER or ACK whose lease cannot be parsed must be dropped without raising
 * an event. A malformed OFFER must not affect a following valid one.
 */
static void test_malformed_lease(void) {
        const struct in_addr addr_server = (struct in_addr){ htonl(10 << 24 | 1) };
        const struct in_addr addr_client = (struct in_addr){ htonl(10 << 24 | 2) };
        _c_cleanup_(netns_closep) int netns = -1;
        _c_cleanup_(link_deinit) Link link_server = LINK_NULL(link_server);
        _c_cleanup_(link_deinit) Link link_client = LINK_NULL(link_client);
        _c_cleanup_(n_dhcp4_client_config_freep) NDhcp4ClientConfig *client_config = NULL;
        _c_cleanup_(n_dhcp4_client_probe_config_freep) NDhcp4ClientProbeConfig *probe_config = NULL;
        _c_cleanup_(n_dhcp4_client_unrefp) NDhcp4Client *client = NULL;
        _c_cleanup_(n_dhcp4_client_probe_freep) NDhcp4ClientProbe *probe = NULL;
        _c_cleanup_(n_dhcp4_incoming_freep) NDhcp4Incoming *discover = NULL;
        _c_cleanup_(n_dhcp4_incoming_freep) NDhcp4Incoming *request = NULL;
        NDhcp4SConnection connection_server = N_DHCP4_S_CONNECTION_NULL(connection_server);
        NDhcp4ClientEvent *event;
        int r, fd_client, fd_server;

        /* setup */

        netns_get(&netns);
        link_new_veth(&link_server, &link_client, netns, netns);
        link_add_ip4(&link_server, &addr_server, 8);

        r = n_dhcp4_s_connection_init(&connection_server, link_server.ifindex);
        c_assert(!r);
        n_dhcp4_s_connection_get_fd(&connection_server, &fd_server);

        r = n_dhcp4_client_config_new(&client_config);
        c_assert(!r);

        n_dhcp4_client_config_set_ifindex(client_config, link_client.ifindex);
        n_dhcp4_client_config_set_transport(client_config, N_DHCP4_TRANSPORT_ETHERNET);
        n_dhcp4_client_config_set_mac(client_config, link_client.mac.ether_addr_octet, ETH_ALEN);
        n_dhcp4_client_config_set_broadcast_mac(client_config,
                                                (const uint8_t[]){ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
                                                ETH_ALEN);
        r = n_dhcp4_client_config_set_client_id(client_config,
                                                (void *)"client-id",
                                                strlen("client-id"));
        c_assert(!r);

        r = n_dhcp4_client_new(&client, client_config);
        c_assert(!r);
        n_dhcp4_client_get_fd(client, &fd_client);

        r = n_dhcp4_client_probe_config_new(&probe_config);
        c_assert(!r);

        n_dhcp4_client_probe_config_set_start_delay(probe_config, 1);

        r = n_dhcp4_client_probe(client, &probe, probe_config);
        c_assert(!r);

        /* the start delay expires and the client sends a DISCOVER */

        test_poll(fd_client);
        r = n_dhcp4_client_dispatch(client);
        c_assert(!r);

        test_poll(fd_server);
        r = n_dhcp4_s_connection_dispatch_io(&connection_server, &discover);
        c_assert(!r);
        c_assert(discover);

        /* send an OFFER with a zero-length lease time, then a valid one */

        test_send_reply(&connection_server, discover, N_DHCP4_MESSAGE_OFFER, &addr_server, &addr_client, 0);
        test_send_reply(&connection_server, discover, N_DHCP4_MESSAGE_OFFER, &addr_server, &addr_client, sizeof(uint32_t));

        do {
                test_poll(fd_client);
                r = n_dhcp4_client_dispatch(client);
                c_assert(r >= 0);

                r = n_dhcp4_client_pop_event(client, &event);
                c_assert(!r);
        } while (!event);

        c_assert(event->event == N_DHCP4_CLIENT_EVENT_OFFER);
        c_assert(event->offer.lease);

        /* select the OFFER and answer the REQUEST with a zero-length lease time */

        r = n_dhcp4_client_lease_select(event->offer.lease);
        c_assert(!r);

        test_poll(fd_server);
        r = n_dhcp4_s_connection_dispatch_io(&connection_server, &request);
        c_assert(!r);
        c_assert(request);

        test_send_reply(&connection_server, request, N_DHCP4_MESSAGE_ACK, &addr_server, &addr_client, 0);

        /* the connection drops its pending request as soon as it receives the ACK */
        while (probe->connection.request) {
                test_poll(fd_client);
                r = n_dhcp4_client_dispatch(client);
                c_assert(r >= 0);
        }

        r = n_dhcp4_client_pop_event(client, &event);
        c_assert(!r);
        c_assert(!event);

        /* teardown */

        n_dhcp4_s_connection_deinit(&connection_server);
}

int main(int argc, char **argv) {
        test_setup();

        test_malformed_lease();

        return 0;
}
