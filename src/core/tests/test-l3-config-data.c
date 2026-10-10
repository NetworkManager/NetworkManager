/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "src/core/nm-default-daemon.h"

#include "nm-l3-config-data.h"

#include <linux/rtnetlink.h>

#include "nm-test-utils-core.h"

/*****************************************************************************/

static void
test_l3cd_cmp_default_routes(void)
{
    nm_auto_unref_dedup_multi_index NMDedupMultiIndex *multi_idx = nm_dedup_multi_index_new();
    nm_auto_unref_l3cd_init NML3ConfigData            *a         = NULL;
    nm_auto_unref_l3cd_init NML3ConfigData            *b         = NULL;
    const int                                          IFINDEX   = 1;

    a = nm_l3_config_data_new(multi_idx, IFINDEX, NM_IP_CONFIG_SOURCE_USER);
    nm_l3_config_data_add_route_4(
        a,
        NM_PLATFORM_IP4_ROUTE_INIT(.ifindex = IFINDEX,
                                   .network = 0,
                                   .plen    = 0,
                                   .gateway = nmtst_inet4_from_string("192.168.1.1"),
                                   .metric  = 100));

    b = nm_l3_config_data_new(multi_idx, IFINDEX, NM_IP_CONFIG_SOURCE_USER);
    nm_l3_config_data_add_route_4(
        b,
        NM_PLATFORM_IP4_ROUTE_INIT(.ifindex       = IFINDEX,
                                   .network       = 0,
                                   .plen          = 0,
                                   .gateway       = nmtst_inet4_from_string("192.168.1.1"),
                                   .metric        = 100,
                                   .table_coerced = nm_platform_route_table_coerce(100)));

    nm_l3_config_data_seal(a);
    nm_l3_config_data_seal(b);

    g_assert(nm_l3_config_data_get_best_default_route(a, AF_INET));
    g_assert(!nm_l3_config_data_get_best_default_route(b, AF_INET));

    g_assert_cmpint(nm_l3_config_data_cmp_full(a, b, NM_L3_CONFIG_CMP_FLAGS_ROUTES_ID), !=, 0);
    g_assert_cmpint(nm_l3_config_data_cmp_full(b, a, NM_L3_CONFIG_CMP_FLAGS_ROUTES_ID), !=, 0);

    g_assert_cmpint(nm_l3_config_data_cmp_full(a, b, NM_L3_CONFIG_CMP_FLAGS_ROUTES), !=, 0);
    g_assert_cmpint(nm_l3_config_data_cmp_full(b, a, NM_L3_CONFIG_CMP_FLAGS_ROUTES), !=, 0);

    g_assert_cmpint(nm_l3_config_data_cmp_full(a, b, NM_L3_CONFIG_CMP_FLAGS_ADDRESSES), ==, 0);
    g_assert_cmpint(nm_l3_config_data_cmp_full(b, a, NM_L3_CONFIG_CMP_FLAGS_ADDRESSES), ==, 0);

    g_assert_cmpint(nm_l3_config_data_cmp_full(a, a, NM_L3_CONFIG_CMP_FLAGS_ALL), ==, 0);
    g_assert_cmpint(nm_l3_config_data_cmp_full(b, b, NM_L3_CONFIG_CMP_FLAGS_ALL), ==, 0);
}

typedef struct {
    const char *gateway;
    guint32     metric;
    guint8      rt_pref;
} TestRoute6;

static struct in6_addr
_best_default_route_6_gateway(NMDedupMultiIndex *multi_idx,
                              int                ifindex,
                              const TestRoute6  *routes,
                              guint              n_routes)
{
    nm_auto_unref_l3cd_init NML3ConfigData *l3cd = NULL;
    const NMPObject                        *best;
    guint                                   i;

    l3cd = nm_l3_config_data_new(multi_idx, ifindex, NM_IP_CONFIG_SOURCE_USER);

    for (i = 0; i < n_routes; i++) {
        nm_l3_config_data_add_route_6(
            l3cd,
            NM_PLATFORM_IP6_ROUTE_INIT(.ifindex = ifindex,
                                       .network = in6addr_any,
                                       .plen    = 0,
                                       .gateway = nmtst_inet6_from_string(routes[i].gateway),
                                       .metric  = routes[i].metric,
                                       .rt_pref = routes[i].rt_pref));
    }

    nm_l3_config_data_seal(l3cd);

    g_assert_cmpint(nm_l3_config_data_get_num_routes(l3cd, AF_INET6), ==, n_routes);

    best = nm_l3_config_data_get_best_default_route(l3cd, AF_INET6);
    g_assert_true(best);

    return NMP_OBJECT_CAST_IP6_ROUTE(best)->gateway;
}

static void
test_l3cd_best_default_route_6_rt_pref(void)
{
    nm_auto_unref_dedup_multi_index NMDedupMultiIndex *multi_idx = nm_dedup_multi_index_new();
    const int                                          IFINDEX   = 1;
    struct in6_addr                                    gw;
    struct in6_addr                                    gw_rev;

    /* With the same metric, the route with the higher router preference wins.
     * The result must not depend on the order in which the routes are added. */
    {
        static const struct {
            guint8      rt_pref_a;
            guint8      rt_pref_b;
            const char *expected_gateway;
        } prefs[] = {
            {NM_ICMPV6_ROUTER_PREF_LOW, NM_ICMPV6_ROUTER_PREF_HIGH, "2001:db8::2"},
            {NM_ICMPV6_ROUTER_PREF_LOW, NM_ICMPV6_ROUTER_PREF_MEDIUM, "2001:db8::2"},
            {NM_ICMPV6_ROUTER_PREF_MEDIUM, NM_ICMPV6_ROUTER_PREF_HIGH, "2001:db8::2"},
            {NM_ICMPV6_ROUTER_PREF_HIGH, NM_ICMPV6_ROUTER_PREF_MEDIUM, "2001:db8::1"},
            {NM_ICMPV6_ROUTER_PREF_HIGH, NM_ICMPV6_ROUTER_PREF_LOW, "2001:db8::1"},
            {NM_ICMPV6_ROUTER_PREF_MEDIUM, NM_ICMPV6_ROUTER_PREF_LOW, "2001:db8::1"},
            {NM_ICMPV6_ROUTER_PREF_INVALID, NM_ICMPV6_ROUTER_PREF_LOW, "2001:db8::1"},
            {NM_ICMPV6_ROUTER_PREF_INVALID, NM_ICMPV6_ROUTER_PREF_HIGH, "2001:db8::2"},
        };
        guint i;

        for (i = 0; i < G_N_ELEMENTS(prefs); i++) {
            const TestRoute6 routes[] = {
                {"2001:db8::1", 100, prefs[i].rt_pref_a},
                {"2001:db8::2", 100, prefs[i].rt_pref_b},
            };
            const TestRoute6 routes_rev[] = {
                {"2001:db8::2", 100, prefs[i].rt_pref_b},
                {"2001:db8::1", 100, prefs[i].rt_pref_a},
            };

            gw = _best_default_route_6_gateway(multi_idx, IFINDEX, routes, G_N_ELEMENTS(routes));
            nmtst_assert_ip6_address(&gw, prefs[i].expected_gateway);

            gw_rev = _best_default_route_6_gateway(multi_idx,
                                                   IFINDEX,
                                                   routes_rev,
                                                   G_N_ELEMENTS(routes_rev));
            nmtst_assert_ip6_address(&gw_rev, prefs[i].expected_gateway);
        }
    }

    /* The metric takes precedence over the router preference. */
    {
        const TestRoute6 routes[] = {
            {"2001:db8::1", 100, NM_ICMPV6_ROUTER_PREF_LOW},
            {"2001:db8::2", 200, NM_ICMPV6_ROUTER_PREF_HIGH},
        };
        const TestRoute6 routes_rev[] = {
            {"2001:db8::2", 200, NM_ICMPV6_ROUTER_PREF_HIGH},
            {"2001:db8::1", 100, NM_ICMPV6_ROUTER_PREF_LOW},
        };

        gw = _best_default_route_6_gateway(multi_idx, IFINDEX, routes, G_N_ELEMENTS(routes));
        nmtst_assert_ip6_address(&gw, "2001:db8::1");

        gw_rev =
            _best_default_route_6_gateway(multi_idx, IFINDEX, routes_rev, G_N_ELEMENTS(routes_rev));
        nmtst_assert_ip6_address(&gw_rev, "2001:db8::1");
    }

    /* With more than two routes, the one with the best preference wins. */
    {
        const TestRoute6 routes[] = {
            {"2001:db8::1", 100, NM_ICMPV6_ROUTER_PREF_MEDIUM},
            {"2001:db8::2", 100, NM_ICMPV6_ROUTER_PREF_LOW},
            {"2001:db8::3", 100, NM_ICMPV6_ROUTER_PREF_HIGH},
            {"2001:db8::4", 100, NM_ICMPV6_ROUTER_PREF_MEDIUM},
        };

        gw = _best_default_route_6_gateway(multi_idx, IFINDEX, routes, G_N_ELEMENTS(routes));
        nmtst_assert_ip6_address(&gw, "2001:db8::3");
    }

    /* If metric and preference are equal, the result is still deterministic. */
    {
        const TestRoute6 routes[] = {
            {"2001:db8::1", 100, NM_ICMPV6_ROUTER_PREF_MEDIUM},
            {"2001:db8::2", 100, NM_ICMPV6_ROUTER_PREF_MEDIUM},
        };
        const TestRoute6 routes_rev[] = {
            {"2001:db8::2", 100, NM_ICMPV6_ROUTER_PREF_MEDIUM},
            {"2001:db8::1", 100, NM_ICMPV6_ROUTER_PREF_MEDIUM},
        };

        gw = _best_default_route_6_gateway(multi_idx, IFINDEX, routes, G_N_ELEMENTS(routes));
        gw_rev =
            _best_default_route_6_gateway(multi_idx, IFINDEX, routes_rev, G_N_ELEMENTS(routes_rev));
        g_assert_true(IN6_ARE_ADDR_EQUAL(&gw, &gw_rev));
    }
}

static void
test_l3cd_best_default_route_6_replace(void)
{
    nm_auto_unref_dedup_multi_index NMDedupMultiIndex *multi_idx = nm_dedup_multi_index_new();
    nm_auto_unref_l3cd_init NML3ConfigData            *l3cd      = NULL;
    const int                                          IFINDEX   = 1;
    const NMPObject                                   *best;
    gboolean                                           changed_best;

    l3cd = nm_l3_config_data_new(multi_idx, IFINDEX, NM_IP_CONFIG_SOURCE_USER);

    nm_l3_config_data_add_route_6(
        l3cd,
        NM_PLATFORM_IP6_ROUTE_INIT(.ifindex = IFINDEX,
                                   .network = in6addr_any,
                                   .gateway = nmtst_inet6_from_string("2001:db8::1"),
                                   .metric  = 100,
                                   .rt_pref = NM_ICMPV6_ROUTER_PREF_HIGH));
    nm_l3_config_data_add_route_6(
        l3cd,
        NM_PLATFORM_IP6_ROUTE_INIT(.ifindex = IFINDEX,
                                   .network = in6addr_any,
                                   .gateway = nmtst_inet6_from_string("2001:db8::2"),
                                   .metric  = 100,
                                   .rt_pref = NM_ICMPV6_ROUTER_PREF_MEDIUM));

    best = nm_l3_config_data_get_best_default_route(l3cd, AF_INET6);
    g_assert_true(best);
    nmtst_assert_ip6_address(&NMP_OBJECT_CAST_IP6_ROUTE(best)->gateway, "2001:db8::1");

    /* Replace the best route with one that has the same ID but a lower
     * preference. The other route must become the best one. */
    nm_l3_config_data_add_route_full(
        l3cd,
        AF_INET6,
        NULL,
        NM_PLATFORM_IP_ROUTE_CAST(
            NM_PLATFORM_IP6_ROUTE_INIT(.ifindex = IFINDEX,
                                       .network = in6addr_any,
                                       .gateway = nmtst_inet6_from_string("2001:db8::1"),
                                       .metric  = 100,
                                       .rt_pref = NM_ICMPV6_ROUTER_PREF_LOW)),
        NM_L3_CONFIG_ADD_FLAGS_NONE,
        NULL,
        &changed_best);
    g_assert_true(changed_best);
    g_assert_cmpint(nm_l3_config_data_get_num_routes(l3cd, AF_INET6), ==, 2);

    best = nm_l3_config_data_get_best_default_route(l3cd, AF_INET6);
    g_assert_true(best);
    nmtst_assert_ip6_address(&NMP_OBJECT_CAST_IP6_ROUTE(best)->gateway, "2001:db8::2");
}

static void
test_l3cd_best_default_route_6_replace_keep(void)
{
    nm_auto_unref_dedup_multi_index NMDedupMultiIndex *multi_idx = nm_dedup_multi_index_new();
    nm_auto_unref_l3cd_init NML3ConfigData            *l3cd      = NULL;
    const int                                          IFINDEX   = 1;
    const NMPObject                                   *best;
    gboolean                                           changed_best;
    static const struct {
        guint8  rt_pref;
        guint32 mtu;
    } replacements[] = {
        /* Only a field that is not considered for the best default route changes. */
        {NM_ICMPV6_ROUTER_PREF_MEDIUM, 1400},
        /* The preference goes up. */
        {NM_ICMPV6_ROUTER_PREF_HIGH, 1400},
    };
    guint i;

    l3cd = nm_l3_config_data_new(multi_idx, IFINDEX, NM_IP_CONFIG_SOURCE_USER);

    nm_l3_config_data_add_route_6(
        l3cd,
        NM_PLATFORM_IP6_ROUTE_INIT(.ifindex = IFINDEX,
                                   .network = in6addr_any,
                                   .gateway = nmtst_inet6_from_string("2001:db8::1"),
                                   .metric  = 100,
                                   .rt_pref = NM_ICMPV6_ROUTER_PREF_MEDIUM));
    nm_l3_config_data_add_route_6(
        l3cd,
        NM_PLATFORM_IP6_ROUTE_INIT(.ifindex = IFINDEX,
                                   .network = in6addr_any,
                                   .gateway = nmtst_inet6_from_string("2001:db8::2"),
                                   .metric  = 100,
                                   .rt_pref = NM_ICMPV6_ROUTER_PREF_LOW));

    best = nm_l3_config_data_get_best_default_route(l3cd, AF_INET6);
    g_assert_true(best);
    nmtst_assert_ip6_address(&NMP_OBJECT_CAST_IP6_ROUTE(best)->gateway, "2001:db8::1");

    /* Replace the best route with one that has the same ID and that is
     * not worse. It stays the best route, and the best route must point
     * to the new object. */
    for (i = 0; i < G_N_ELEMENTS(replacements); i++) {
        nm_auto_nmpobj const NMPObject *obj_new_ref = NULL;

        nm_l3_config_data_add_route_full(
            l3cd,
            AF_INET6,
            NULL,
            NM_PLATFORM_IP_ROUTE_CAST(
                NM_PLATFORM_IP6_ROUTE_INIT(.ifindex = IFINDEX,
                                           .network = in6addr_any,
                                           .gateway = nmtst_inet6_from_string("2001:db8::1"),
                                           .metric  = 100,
                                           .rt_pref = replacements[i].rt_pref,
                                           .mtu     = replacements[i].mtu)),
            NM_L3_CONFIG_ADD_FLAGS_NONE,
            &obj_new_ref,
            &changed_best);
        g_assert_true(changed_best);
        g_assert_cmpint(nm_l3_config_data_get_num_routes(l3cd, AF_INET6), ==, 2);

        best = nm_l3_config_data_get_best_default_route(l3cd, AF_INET6);
        g_assert_true(best == obj_new_ref);
        nmtst_assert_ip6_address(&NMP_OBJECT_CAST_IP6_ROUTE(best)->gateway, "2001:db8::1");
        g_assert_cmpint(NMP_OBJECT_CAST_IP6_ROUTE(best)->rt_pref, ==, replacements[i].rt_pref);
        g_assert_cmpint(NMP_OBJECT_CAST_IP6_ROUTE(best)->mtu, ==, replacements[i].mtu);
    }
}

static void
test_l3cd_merge_routes_nexthops(void)
{
    nm_auto_unref_dedup_multi_index NMDedupMultiIndex *multi_idx = nm_dedup_multi_index_new();
    nm_auto_unref_l3cd_init NML3ConfigData            *a         = NULL;
    nm_auto_unref_l3cd_init NML3ConfigData            *b         = NULL;
    nm_auto_unref_l3cd_init NML3ConfigData            *c         = NULL;
    const int                                          IFINDEX   = 1;
    const NMPlatformIP6NextHop                        *nh6;

    /*
     * l3cd A:
     *
     * l3cd B:
     *  - nexthop: id 1 dev 1 via 3fff::1
     *  - nexthop: id 2 dev 1 via 3fff::2
     *  - route:   fd01::/64 nhid 1
     *  - route:   fd03::/64 dev 1 via 3fff::3
     *
     * l3cd C:
     *  - nexthop: id 4 dev 1 via 3fff::4
     *  - nexthop: id 5 dev 1 via 3fff::5
     *  - nexthop: id 6 dev 1 via 3fff::6
     *  - nexthop: id 8 dev 1 via 3fff::8
     *  - route:   fd06::/64 nhid 6
     *  - route:   fd07::/64 dev 1 via 3fff::7
     *  - route:   ::/0 nhid 8
     */

    a = nm_l3_config_data_new(multi_idx, IFINDEX, NM_IP_CONFIG_SOURCE_USER);

    b = nm_l3_config_data_new(multi_idx, IFINDEX, NM_IP_CONFIG_SOURCE_USER);
    nm_l3_config_data_add_nexthop_6(
        b,
        NM_PLATFORM_IP6_NEXTHOP_INIT(.ifindex   = IFINDEX,
                                     .id        = 1,
                                     .nh_source = NM_IP_CONFIG_SOURCE_NDISC,
                                     .gateway   = nmtst_inet6_from_string("3fff::1")));
    nm_l3_config_data_add_nexthop_6(
        b,
        NM_PLATFORM_IP6_NEXTHOP_INIT(.ifindex   = IFINDEX,
                                     .id        = 2,
                                     .nh_source = NM_IP_CONFIG_SOURCE_NDISC,
                                     .gateway   = nmtst_inet6_from_string("3fff::2")));
    nm_l3_config_data_add_route_6(
        b,
        NM_PLATFORM_IP6_ROUTE_INIT(.ifindex = IFINDEX,
                                   .network = nmtst_inet6_from_string("fd01::"),
                                   .plen    = 64,
                                   .nhid    = 1,
                                   .gateway = nmtst_inet6_from_string("3fff::1"),
                                   .metric  = 100));
    nm_l3_config_data_add_route_6(
        b,
        NM_PLATFORM_IP6_ROUTE_INIT(.ifindex = IFINDEX,
                                   .network = nmtst_inet6_from_string("fd03::"),
                                   .plen    = 64,
                                   .gateway = nmtst_inet6_from_string("3fff::3"),
                                   .metric  = 100));

    c = nm_l3_config_data_new(multi_idx, IFINDEX, NM_IP_CONFIG_SOURCE_USER);
    nm_l3_config_data_add_nexthop_6(
        c,
        NM_PLATFORM_IP6_NEXTHOP_INIT(.ifindex   = IFINDEX,
                                     .id        = 4,
                                     .nh_source = NM_IP_CONFIG_SOURCE_NDISC,
                                     .gateway   = nmtst_inet6_from_string("3fff::4")));
    nm_l3_config_data_add_nexthop_6(
        c,
        NM_PLATFORM_IP6_NEXTHOP_INIT(.ifindex   = IFINDEX,
                                     .id        = 5,
                                     .nh_source = NM_IP_CONFIG_SOURCE_NDISC,
                                     .gateway   = nmtst_inet6_from_string("3fff::5")));
    nm_l3_config_data_add_nexthop_6(
        c,
        NM_PLATFORM_IP6_NEXTHOP_INIT(.ifindex   = IFINDEX,
                                     .id        = 6,
                                     .nh_source = NM_IP_CONFIG_SOURCE_NDISC,
                                     .gateway   = nmtst_inet6_from_string("3fff::6")));
    nm_l3_config_data_add_nexthop_6(
        c,
        NM_PLATFORM_IP6_NEXTHOP_INIT(.ifindex   = IFINDEX,
                                     .id        = 8,
                                     .nh_source = NM_IP_CONFIG_SOURCE_NDISC,
                                     .gateway   = nmtst_inet6_from_string("3fff::8")));
    nm_l3_config_data_add_route_6(
        c,
        NM_PLATFORM_IP6_ROUTE_INIT(.ifindex = IFINDEX,
                                   .network = nmtst_inet6_from_string("fd06::"),
                                   .plen    = 64,
                                   .nhid    = 6,
                                   .gateway = nmtst_inet6_from_string("3fff::6"),
                                   .metric  = 100));
    nm_l3_config_data_add_route_6(
        c,
        NM_PLATFORM_IP6_ROUTE_INIT(.ifindex = IFINDEX,
                                   .network = nmtst_inet6_from_string("fd07::"),
                                   .plen    = 64,
                                   .gateway = nmtst_inet6_from_string("3fff::7"),
                                   .metric  = 100));
    nm_l3_config_data_add_route_6(
        c,
        NM_PLATFORM_IP6_ROUTE_INIT(.ifindex = IFINDEX,
                                   .network = nmtst_inet6_from_string("::"),
                                   .plen    = 0,
                                   .nhid    = 8,
                                   .gateway = nmtst_inet6_from_string("3fff::8"),
                                   .metric  = 100));

    /* Nexthops not referenced by a route are removed during the merge */

    nm_l3_config_data_merge(a,
                            b,
                            NM_L3_CONFIG_MERGE_FLAGS_NONE,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            NULL);
    nm_l3_config_data_merge(a,
                            c,
                            NM_L3_CONFIG_MERGE_FLAGS_NONE,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            NULL);

    nm_l3_config_data_log(a, "merged", "", LOGL_DEBUG, LOGD_PLATFORM);

    g_assert_cmpint(nm_l3_config_data_get_num_nexthops(a, AF_INET6), ==, 3);
    g_assert_cmpint(nm_l3_config_data_get_num_routes(a, AF_INET6), ==, 5);

    nh6 = nmtst_l3_config_data_get_nexthop_at_6(a, 0);
    g_assert_true(nh6);
    g_assert_cmpint(nh6->id, ==, 1);
    nh6 = nmtst_l3_config_data_get_nexthop_at_6(a, 1);
    g_assert_true(nh6);
    g_assert_cmpint(nh6->id, ==, 6);
    nh6 = nmtst_l3_config_data_get_nexthop_at_6(a, 2);
    g_assert_true(nh6);
    g_assert_cmpint(nh6->id, ==, 8);

    /* Merge without default routes */

    nm_clear_l3cd(&a);
    a = nm_l3_config_data_new(multi_idx, IFINDEX, NM_IP_CONFIG_SOURCE_USER);
    nm_l3_config_data_merge(a,
                            b,
                            NM_L3_CONFIG_MERGE_FLAGS_NO_DEFAULT_ROUTES,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            NULL);
    nm_l3_config_data_merge(a,
                            c,
                            NM_L3_CONFIG_MERGE_FLAGS_NO_DEFAULT_ROUTES,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            NULL);

    nm_l3_config_data_log(a, "merged-no-default-routes", "", LOGL_DEBUG, LOGD_PLATFORM);

    g_assert_cmpint(nm_l3_config_data_get_num_nexthops(a, AF_INET6), ==, 2);
    g_assert_cmpint(nm_l3_config_data_get_num_routes(a, AF_INET6), ==, 4);

    nh6 = nmtst_l3_config_data_get_nexthop_at_6(a, 0);
    g_assert_true(nh6);
    g_assert_cmpint(nh6->id, ==, 1);
    nh6 = nmtst_l3_config_data_get_nexthop_at_6(a, 1);
    g_assert_true(nh6);
    g_assert_cmpint(nh6->id, ==, 6);

    /* Merge without any routes */

    nm_clear_l3cd(&a);
    a = nm_l3_config_data_new(multi_idx, IFINDEX, NM_IP_CONFIG_SOURCE_USER);

    nm_l3_config_data_merge(a,
                            b,
                            NM_L3_CONFIG_MERGE_FLAGS_NO_ROUTES,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            NULL);
    nm_l3_config_data_merge(a,
                            c,
                            NM_L3_CONFIG_MERGE_FLAGS_NO_ROUTES,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            NULL);

    nm_l3_config_data_log(a, "merged-no-routes", "", LOGL_DEBUG, LOGD_PLATFORM);

    g_assert_cmpint(nm_l3_config_data_get_num_nexthops(a, AF_INET6), ==, 0);
    g_assert_cmpint(nm_l3_config_data_get_num_routes(a, AF_INET6), ==, 0);

    /* Merge without default routes, but C has IGNORE_MERGE_NO_DEFAULT_ROUTES:
     * the default route of C and its nexthop are kept. */

    nm_clear_l3cd(&a);
    a = nm_l3_config_data_new(multi_idx, IFINDEX, NM_IP_CONFIG_SOURCE_USER);
    nm_l3_config_data_set_flags(c, NM_L3_CONFIG_DAT_FLAGS_IGNORE_MERGE_NO_DEFAULT_ROUTES);

    nm_l3_config_data_merge(a,
                            c,
                            NM_L3_CONFIG_MERGE_FLAGS_NO_DEFAULT_ROUTES,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            NULL);

    nm_l3_config_data_log(a, "merged-ignore-no-default-routes", "", LOGL_DEBUG, LOGD_PLATFORM);

    g_assert_cmpint(nm_l3_config_data_get_num_nexthops(a, AF_INET6), ==, 2);
    g_assert_cmpint(nm_l3_config_data_get_num_routes(a, AF_INET6), ==, 3);

    nh6 = nmtst_l3_config_data_get_nexthop_at_6(a, 0);
    g_assert_true(nh6);
    g_assert_cmpint(nh6->id, ==, 6);
    nh6 = nmtst_l3_config_data_get_nexthop_at_6(a, 1);
    g_assert_true(nh6);
    g_assert_cmpint(nh6->id, ==, 8);
}

static void
test_l3cd_merge_nexthops_ifindex(void)
{
    nm_auto_unref_dedup_multi_index NMDedupMultiIndex *multi_idx = nm_dedup_multi_index_new();
    nm_auto_unref_l3cd_init NML3ConfigData            *a         = NULL;
    nm_auto_unref_l3cd_init NML3ConfigData            *b         = NULL;
    const NMPlatformIP6NextHop                        *nh6;
    struct in6_addr                                    gw;

    /* Merging into a l3cd with a different ifindex rewrites the ifindex of
     * the nexthops, as for addresses and routes. */

    b = nm_l3_config_data_new(multi_idx, 1, NM_IP_CONFIG_SOURCE_USER);
    nm_l3_config_data_add_nexthop_6(
        b,
        NM_PLATFORM_IP6_NEXTHOP_INIT(.ifindex   = 1,
                                     .id        = 1,
                                     .nh_source = NM_IP_CONFIG_SOURCE_NDISC,
                                     .gateway   = nmtst_inet6_from_string("3fff::1")));
    nm_l3_config_data_add_route_6(
        b,
        NM_PLATFORM_IP6_ROUTE_INIT(.ifindex = 1,
                                   .network = nmtst_inet6_from_string("fd01::"),
                                   .plen    = 64,
                                   .nhid    = 1,
                                   .gateway = nmtst_inet6_from_string("3fff::1"),
                                   .metric  = 100));

    a = nm_l3_config_data_new(multi_idx, 2, NM_IP_CONFIG_SOURCE_USER);
    nm_l3_config_data_merge(a,
                            b,
                            NM_L3_CONFIG_MERGE_FLAGS_NONE,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            NULL);

    g_assert_cmpint(nm_l3_config_data_get_num_nexthops(a, AF_INET6), ==, 1);
    nh6 = nmtst_l3_config_data_get_nexthop_at_6(a, 0);
    g_assert_true(nh6);
    g_assert_cmpint(nh6->id, ==, 1);
    g_assert_cmpint(nh6->ifindex, ==, 2);
    gw = nmtst_inet6_from_string("3fff::1");
    g_assert_true(IN6_ARE_ADDR_EQUAL(&nh6->gateway, &gw));
}

static void
test_l3cd_cmp_nexthops(void)
{
    nm_auto_unref_dedup_multi_index NMDedupMultiIndex *multi_idx = nm_dedup_multi_index_new();
    nm_auto_unref_l3cd_init NML3ConfigData            *a         = NULL;
    nm_auto_unref_l3cd_init NML3ConfigData            *b         = NULL;
    const int                                          IFINDEX   = 1;

    /* Two nexthops with the same id but a different gateway. They are equal
     * with NEXTHOPS_ID and different with NEXTHOPS. */

    a = nm_l3_config_data_new(multi_idx, IFINDEX, NM_IP_CONFIG_SOURCE_USER);
    nm_l3_config_data_add_nexthop_6(
        a,
        NM_PLATFORM_IP6_NEXTHOP_INIT(.ifindex   = IFINDEX,
                                     .id        = 1,
                                     .nh_source = NM_IP_CONFIG_SOURCE_NDISC,
                                     .gateway   = nmtst_inet6_from_string("3fff::1")));

    b = nm_l3_config_data_new(multi_idx, IFINDEX, NM_IP_CONFIG_SOURCE_USER);
    nm_l3_config_data_add_nexthop_6(
        b,
        NM_PLATFORM_IP6_NEXTHOP_INIT(.ifindex   = IFINDEX,
                                     .id        = 1,
                                     .nh_source = NM_IP_CONFIG_SOURCE_NDISC,
                                     .gateway   = nmtst_inet6_from_string("3fff::2")));

    g_assert_cmpint(nm_l3_config_data_cmp_full(a, b, NM_L3_CONFIG_CMP_FLAGS_NEXTHOPS_ID), ==, 0);
    g_assert_cmpint(nm_l3_config_data_cmp_full(a, b, NM_L3_CONFIG_CMP_FLAGS_NEXTHOPS), !=, 0);
    g_assert_cmpint(nm_l3_config_data_cmp_full(a, b, NM_L3_CONFIG_CMP_FLAGS_ALL), !=, 0);
    g_assert_cmpint(nm_l3_config_data_cmp_full(a, b, NM_L3_CONFIG_CMP_FLAGS_ROUTES), ==, 0);
}

static void
test_l3cd_clone_nexthops(void)
{
    nm_auto_unref_dedup_multi_index NMDedupMultiIndex *multi_idx = nm_dedup_multi_index_new();
    nm_auto_unref_l3cd_init NML3ConfigData            *a         = NULL;
    nm_auto_unref_l3cd_init NML3ConfigData            *b         = NULL;
    const int                                          IFINDEX   = 1;

    /*
     * l3cd:
     *  - nexthop: id 1 dev 1 via 3fff::1  (referenced by a route)
     *  - nexthop: id 2 dev 1 via 3fff::2  (not referenced by a route)
     *  - route:   fd01::/64 nhid 1
     *  - route:   fd03::/64 dev 1 via 3fff::3
     */

    a = nm_l3_config_data_new(multi_idx, IFINDEX, NM_IP_CONFIG_SOURCE_USER);
    nm_l3_config_data_add_nexthop_6(
        a,
        NM_PLATFORM_IP6_NEXTHOP_INIT(.ifindex   = IFINDEX,
                                     .id        = 1,
                                     .nh_source = NM_IP_CONFIG_SOURCE_NDISC,
                                     .gateway   = nmtst_inet6_from_string("3fff::1")));
    nm_l3_config_data_add_nexthop_6(
        a,
        NM_PLATFORM_IP6_NEXTHOP_INIT(.ifindex   = IFINDEX,
                                     .id        = 2,
                                     .nh_source = NM_IP_CONFIG_SOURCE_NDISC,
                                     .gateway   = nmtst_inet6_from_string("3fff::2")));
    nm_l3_config_data_add_route_6(
        a,
        NM_PLATFORM_IP6_ROUTE_INIT(.ifindex = IFINDEX,
                                   .network = nmtst_inet6_from_string("fd01::"),
                                   .plen    = 64,
                                   .nhid    = 1,
                                   .gateway = nmtst_inet6_from_string("3fff::1"),
                                   .metric  = 100));
    nm_l3_config_data_add_route_6(
        a,
        NM_PLATFORM_IP6_ROUTE_INIT(.ifindex = IFINDEX,
                                   .network = nmtst_inet6_from_string("fd03::"),
                                   .plen    = 64,
                                   .gateway = nmtst_inet6_from_string("3fff::3"),
                                   .metric  = 100));

    b = nm_l3_config_data_new_clone(a, IFINDEX);
    g_assert_true(!!b);
    g_assert_cmpint(nm_l3_config_data_cmp_full(a, b, NM_L3_CONFIG_CMP_FLAGS_ALL), ==, 0);
}

static void
_l3cd_add_default_route(NML3ConfigData *l3cd, int addr_family, guint32 table)
{
    NMPlatformIPXRoute route = {
        .rx =
            {
                .ifindex       = 1,
                .rt_source     = NM_IP_CONFIG_SOURCE_USER,
                .table_coerced = nm_platform_route_table_coerce(table),
                .metric        = 50,
            },
    };

    nm_l3_config_data_add_route(l3cd, addr_family, NULL, &route.rx);
}

static gboolean
_l3cd_dns_hash_equal(const NML3ConfigData *a, const NML3ConfigData *b, int addr_family)
{
    nm_auto_free_checksum GChecksum *sum_a = g_checksum_new(G_CHECKSUM_SHA256);
    nm_auto_free_checksum GChecksum *sum_b = g_checksum_new(G_CHECKSUM_SHA256);

    nm_l3_config_data_hash_dns(a, sum_a, addr_family, NM_DNS_IP_CONFIG_TYPE_VPN, FALSE);
    nm_l3_config_data_hash_dns(b, sum_b, addr_family, NM_DNS_IP_CONFIG_TYPE_VPN, FALSE);
    return nm_streq(g_checksum_get_string(sum_a), g_checksum_get_string(sum_b));
}

static void
test_l3cd_dns_default_route(gconstpointer test_data)
{
    nm_auto_unref_dedup_multi_index NMDedupMultiIndex *multi_idx   = nm_dedup_multi_index_new();
    nm_auto_unref_l3cd_init NML3ConfigData            *base        = NULL;
    nm_auto_unref_l3cd_init NML3ConfigData            *hinted      = NULL;
    nm_auto_unref_l3cd_init NML3ConfigData            *clone       = NULL;
    nm_auto_unref_l3cd_init NML3ConfigData            *main_route  = NULL;
    const int                                          addr_family = GPOINTER_TO_INT(test_data);
    const int other_family = addr_family == AF_INET ? AF_INET6 : AF_INET;

    base = nm_l3_config_data_new(multi_idx, 1, NM_IP_CONFIG_SOURCE_USER);
    _l3cd_add_default_route(base, addr_family, 51820);
    nm_l3_config_data_add_nameserver(base, AF_INET, "192.0.2.53");
    nm_l3_config_data_add_nameserver(base, AF_INET6, "2001:db8::53");
    nm_l3_config_data_add_search(base, AF_INET, "example.test");
    nm_l3_config_data_add_search(base, AF_INET6, "example.test");
    nm_l3_config_data_seal(base);

    g_assert(!nm_l3_config_data_get_best_default_route(base, addr_family));
    g_assert(!nm_l3_config_data_has_dns_default_route(base, addr_family));

    hinted = nm_l3_config_data_new_clone(base, 0);
    nm_l3_config_data_set_dns_default_route_hint(hinted, addr_family, TRUE);
    nm_l3_config_data_seal(hinted);
    g_assert(nm_l3_config_data_has_dns_default_route(hinted, addr_family));
    g_assert(!nm_l3_config_data_has_dns_default_route(hinted, other_family));
    g_assert(!nm_l3_config_data_get_best_default_route(hinted, addr_family));
    g_assert_cmpint(nm_l3_config_data_cmp_full(base, hinted, NM_L3_CONFIG_CMP_FLAGS_DNS), !=, 0);
    g_assert_cmpint(nm_l3_config_data_cmp_full(base, hinted, NM_L3_CONFIG_CMP_FLAGS_ROUTES), ==, 0);
    g_assert(!_l3cd_dns_hash_equal(base, hinted, addr_family));
    g_assert(_l3cd_dns_hash_equal(base, hinted, other_family));

    clone = nm_l3_config_data_new_clone(hinted, 0);
    g_assert(nm_l3_config_data_equal(hinted, clone));
    g_assert(nm_l3_config_data_get_dns_default_route_hint(clone, addr_family));
    g_assert(!nm_l3_config_data_get_dns_default_route_hint(clone, other_family));
    nm_l3_config_data_set_dns_default_route_hint(clone, addr_family, FALSE);
    nm_l3_config_data_seal(clone);
    g_assert(nm_l3_config_data_equal(base, clone));
    g_assert(_l3cd_dns_hash_equal(base, clone, addr_family));

    main_route = nm_l3_config_data_new_clone(base, 0);
    _l3cd_add_default_route(main_route, addr_family, 254);
    nm_l3_config_data_seal(main_route);
    g_assert(nm_l3_config_data_get_best_default_route(main_route, addr_family));
    g_assert(!nm_l3_config_data_get_dns_default_route_hint(main_route, addr_family));
    g_assert(nm_l3_config_data_has_dns_default_route(main_route, addr_family));
    g_assert(!_l3cd_dns_hash_equal(base, main_route, addr_family));
    g_assert(_l3cd_dns_hash_equal(hinted, main_route, addr_family));
}

static void
test_l3cd_dns_default_route_merge(gconstpointer test_data)
{
    static const struct {
        NML3ConfigMergeFlags flags;
        gboolean             ignore_no_default;
        gboolean             expected;
    } cases[] = {
        {NM_L3_CONFIG_MERGE_FLAGS_NONE, FALSE, TRUE},
        {NM_L3_CONFIG_MERGE_FLAGS_NO_DNS, FALSE, TRUE},
        {NM_L3_CONFIG_MERGE_FLAGS_NO_ROUTES, FALSE, FALSE},
        {NM_L3_CONFIG_MERGE_FLAGS_NO_DEFAULT_ROUTES, FALSE, FALSE},
        {NM_L3_CONFIG_MERGE_FLAGS_NO_DEFAULT_ROUTES, TRUE, TRUE},
        {NM_L3_CONFIG_MERGE_FLAGS_NO_ROUTES, TRUE, FALSE},
    };
    nm_auto_unref_dedup_multi_index NMDedupMultiIndex *multi_idx   = nm_dedup_multi_index_new();
    nm_auto_unref_l3cd_init NML3ConfigData            *dns         = NULL;
    nm_auto_unref_l3cd_init NML3ConfigData            *routes      = NULL;
    const int                                          addr_family = GPOINTER_TO_INT(test_data);
    guint                                              i;

    dns    = nm_l3_config_data_new(multi_idx, 1, NM_IP_CONFIG_SOURCE_USER);
    routes = nm_l3_config_data_new(multi_idx, 1, NM_IP_CONFIG_SOURCE_USER);
    _l3cd_add_default_route(routes, addr_family, 51820);
    nm_l3_config_data_set_dns_default_route_hint(routes, addr_family, TRUE);
    nm_l3_config_data_seal(routes);
    g_assert(_l3cd_dns_hash_equal(dns, routes, addr_family));

    nm_l3_config_data_add_nameserver(dns,
                                     addr_family,
                                     addr_family == AF_INET ? "192.0.2.53" : "2001:db8::53");
    nm_l3_config_data_add_search(dns, addr_family, "example.test");
    nm_l3_config_data_set_dns_priority(dns, addr_family, 50);
    nm_l3_config_data_seal(dns);

    for (i = 0; i < G_N_ELEMENTS(cases); i++) {
        nm_auto_unref_l3cd_init NML3ConfigData *source = nm_l3_config_data_new_clone(routes, 0);
        nm_auto_unref_l3cd_init NML3ConfigData *merged = nm_l3_config_data_new_clone(dns, 0);

        if (cases[i].ignore_no_default)
            nm_l3_config_data_set_flags(source,
                                        NM_L3_CONFIG_DAT_FLAGS_IGNORE_MERGE_NO_DEFAULT_ROUTES);
        nm_l3_config_data_seal(source);
        nm_l3_config_data_merge(merged, source, cases[i].flags, NULL, NULL, NULL, NULL, NULL, NULL);
        nm_l3_config_data_seal(merged);

        g_assert_cmpint(nm_l3_config_data_get_dns_default_route_hint(merged, addr_family),
                        ==,
                        cases[i].expected);
        g_assert_cmpint(nm_l3_config_data_has_dns_default_route(merged, addr_family),
                        ==,
                        cases[i].expected);
        g_assert_cmpuint(nm_l3_config_data_get_num_routes(merged, addr_family),
                         ==,
                         cases[i].expected);
        g_assert(!nm_l3_config_data_get_best_default_route(merged, addr_family));
        g_assert_cmpint(_l3cd_dns_hash_equal(dns, merged, addr_family), ==, !cases[i].expected);
    }
}

static gboolean
_l3cd_merge_filter_table(const NML3ConfigData      *l3cd,
                         const NMPObject           *obj,
                         NML3ConfigMergeHookResult *result,
                         gpointer                   user_data)
{
    return NMP_OBJECT_CAST_IP_ROUTE(obj)->table_coerced
           == nm_platform_route_table_coerce(GPOINTER_TO_UINT(user_data));
}

static void
test_l3cd_dns_default_route_merge_guards(gconstpointer test_data)
{
    nm_auto_unref_dedup_multi_index NMDedupMultiIndex *multi_idx   = nm_dedup_multi_index_new();
    nm_auto_unref_l3cd_init NML3ConfigData            *routes      = NULL;
    nm_auto_unref_l3cd_init NML3ConfigData            *merged      = NULL;
    const int                                          addr_family = GPOINTER_TO_INT(test_data);
    const int other_family = addr_family == AF_INET ? AF_INET6 : AF_INET;
    guint     i;

    routes = nm_l3_config_data_new(multi_idx, 1, NM_IP_CONFIG_SOURCE_USER);
    _l3cd_add_default_route(routes, addr_family, 51820);
    _l3cd_add_default_route(routes, other_family, 51820);
    nm_l3_config_data_set_dns_default_route_hint(routes, addr_family, TRUE);
    nm_l3_config_data_seal(routes);

    merged = nm_l3_config_data_new(multi_idx, 1, NM_IP_CONFIG_SOURCE_USER);
    nm_l3_config_data_merge(merged,
                            routes,
                            NM_L3_CONFIG_MERGE_FLAGS_NONE,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            NULL);
    nm_l3_config_data_seal(merged);
    g_assert(nm_l3_config_data_has_dns_default_route(merged, addr_family));
    g_assert(!nm_l3_config_data_has_dns_default_route(merged, other_family));
    g_assert_cmpuint(nm_l3_config_data_get_num_routes(merged, addr_family), ==, 1);
    g_assert_cmpuint(nm_l3_config_data_get_num_routes(merged, other_family), ==, 1);

    for (i = 0; i < 2; i++) {
        nm_auto_unref_l3cd_init NML3ConfigData *source = nm_l3_config_data_new_clone(routes, 0);
        NMPlatformIPXRoute                      route  = {
            .rx =
                {
                    .ifindex       = 1,
                    .rt_source     = NM_IP_CONFIG_SOURCE_USER,
                    .table_coerced = nm_platform_route_table_coerce(51821),
                    .metric        = 50,
                    .type_coerced =
                        nm_platform_route_type_coerce(i == 0 ? RTN_BLACKHOLE : RTN_UNICAST),
                },
        };

        if (i == 1) {
            route.rx.plen = addr_family == AF_INET ? 24 : 64;
            if (addr_family == AF_INET)
                route.r4.network = nmtst_inet4_from_string("192.0.2.0");
            else
                route.r6.network = nmtst_inet6_from_string("2001:db8::");
        }
        nm_l3_config_data_add_route(source, addr_family, NULL, &route.rx);
        nm_l3_config_data_seal(source);

        nm_clear_l3cd(&merged);
        merged = nm_l3_config_data_new(multi_idx, 1, NM_IP_CONFIG_SOURCE_USER);
        nm_l3_config_data_merge(merged,
                                source,
                                NM_L3_CONFIG_MERGE_FLAGS_NONE,
                                NULL,
                                NULL,
                                NULL,
                                NULL,
                                _l3cd_merge_filter_table,
                                GUINT_TO_POINTER(51821));
        nm_l3_config_data_seal(merged);
        g_assert_cmpuint(nm_l3_config_data_get_num_routes(merged, addr_family), ==, 1);
        g_assert_cmpuint(nm_l3_config_data_get_num_routes(merged, other_family), ==, 0);
        g_assert(!nm_l3_config_data_get_dns_default_route_hint(merged, addr_family));
        g_assert(!nm_l3_config_data_has_dns_default_route(merged, addr_family));
    }
}

/*****************************************************************************/

NMTST_DEFINE();

int
main(int argc, char **argv)
{
    nmtst_init_with_logging(&argc, &argv, NULL, "ALL");

    g_test_add_func("/l3cd/cmp_default_routes", test_l3cd_cmp_default_routes);
    g_test_add_func("/l3cd/best_default_route_6_rt_pref", test_l3cd_best_default_route_6_rt_pref);
    g_test_add_func("/l3cd/best_default_route_6_replace", test_l3cd_best_default_route_6_replace);
    g_test_add_func("/l3cd/best_default_route_6_replace_keep",
                    test_l3cd_best_default_route_6_replace_keep);
    g_test_add_func("/l3cd/merge_routes_nexthops", test_l3cd_merge_routes_nexthops);
    g_test_add_func("/l3cd/clone_nexthops", test_l3cd_clone_nexthops);
    g_test_add_func("/l3cd/merge_nexthops_ifindex", test_l3cd_merge_nexthops_ifindex);
    g_test_add_func("/l3cd/cmp_nexthops", test_l3cd_cmp_nexthops);
    g_test_add_data_func("/l3cd/dns_default_route/ipv4",
                         GINT_TO_POINTER(AF_INET),
                         test_l3cd_dns_default_route);
    g_test_add_data_func("/l3cd/dns_default_route/ipv6",
                         GINT_TO_POINTER(AF_INET6),
                         test_l3cd_dns_default_route);
    g_test_add_data_func("/l3cd/dns_default_route_merge/ipv4",
                         GINT_TO_POINTER(AF_INET),
                         test_l3cd_dns_default_route_merge);
    g_test_add_data_func("/l3cd/dns_default_route_merge/ipv6",
                         GINT_TO_POINTER(AF_INET6),
                         test_l3cd_dns_default_route_merge);
    g_test_add_data_func("/l3cd/dns_default_route_merge_guards/ipv4",
                         GINT_TO_POINTER(AF_INET),
                         test_l3cd_dns_default_route_merge_guards);
    g_test_add_data_func("/l3cd/dns_default_route_merge_guards/ipv6",
                         GINT_TO_POINTER(AF_INET6),
                         test_l3cd_dns_default_route_merge_guards);

    return g_test_run();
}
