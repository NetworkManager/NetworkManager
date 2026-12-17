/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Copyright (C) 2008 - 2012 Red Hat, Inc.
 */

#ifndef __NM_DISPACHER_API_H__
#define __NM_DISPACHER_API_H__

#define NM_DISPATCHER_DBUS_SERVICE   "org.freedesktop.nm_dispatcher"
#define NM_DISPATCHER_DBUS_INTERFACE "org.freedesktop.nm_dispatcher"
#define NM_DISPATCHER_DBUS_PATH      "/org/freedesktop/nm_dispatcher"

#define NMD_CONNECTION_PROPS_PATH     "path"
#define NMD_CONNECTION_PROPS_FILENAME "filename"
#define NMD_CONNECTION_PROPS_EXTERNAL "external"

#define NMD_DEVICE_PROPS_INTERFACE    "interface"
#define NMD_DEVICE_PROPS_IP_INTERFACE "ip-interface"
#define NMD_DEVICE_PROPS_TYPE         "type"
#define NMD_DEVICE_PROPS_STATE        "state"
#define NMD_DEVICE_PROPS_PATH         "path"

/* Actions */
#define NMD_ACTION_HOSTNAME            "hostname"
#define NMD_ACTION_PREPARE             "prepare"
#define NMD_ACTION_PRE_UP              "pre-up"
#define NMD_ACTION_UP                  "up"
#define NMD_ACTION_PRE_DOWN            "pre-down"
#define NMD_ACTION_DOWN                "down"
#define NMD_ACTION_VPN_PRE_UP          "vpn-pre-up"
#define NMD_ACTION_VPN_UP              "vpn-up"
#define NMD_ACTION_VPN_PRE_DOWN        "vpn-pre-down"
#define NMD_ACTION_VPN_DOWN            "vpn-down"
#define NMD_ACTION_DHCP4_CHANGE        "dhcp4-change"
#define NMD_ACTION_DHCP6_CHANGE        "dhcp6-change"
#define NMD_ACTION_CONNECTIVITY_CHANGE "connectivity-change"
#define NMD_ACTION_REAPPLY             "reapply"
#define NMD_ACTION_DNS_CHANGE          "dns-change"
#define NMD_ACTION_DEVICE_ADD          "device-add"
#define NMD_ACTION_DEVICE_DELETE       "device-delete"

typedef enum {
    NM_DISPATCHER_ACTION_UNKNOWN = -1,
    NM_DISPATCHER_ACTION_HOSTNAME,
    NM_DISPATCHER_ACTION_PREPARE,
    NM_DISPATCHER_ACTION_PRE_UP,
    NM_DISPATCHER_ACTION_UP,
    NM_DISPATCHER_ACTION_PRE_DOWN,
    NM_DISPATCHER_ACTION_DOWN,
    NM_DISPATCHER_ACTION_VPN_PRE_UP,
    NM_DISPATCHER_ACTION_VPN_UP,
    NM_DISPATCHER_ACTION_VPN_PRE_DOWN,
    NM_DISPATCHER_ACTION_VPN_DOWN,
    NM_DISPATCHER_ACTION_DHCP_CHANGE_4,
    NM_DISPATCHER_ACTION_DHCP_CHANGE_6,
    NM_DISPATCHER_ACTION_CONNECTIVITY_CHANGE,
    NM_DISPATCHER_ACTION_REAPPLY,
    NM_DISPATCHER_ACTION_DNS_CHANGE,
    NM_DISPATCHER_ACTION_DEVICE_ADD,
    NM_DISPATCHER_ACTION_DEVICE_DELETE,

    _NM_DISPATCHER_ACTION_NUM,
} NMDispatcherAction;

static const char *const nm_dispatcher_action_strings[_NM_DISPATCHER_ACTION_NUM] = {
    [NM_DISPATCHER_ACTION_HOSTNAME]            = NMD_ACTION_HOSTNAME,
    [NM_DISPATCHER_ACTION_PREPARE]             = NMD_ACTION_PREPARE,
    [NM_DISPATCHER_ACTION_PRE_UP]              = NMD_ACTION_PRE_UP,
    [NM_DISPATCHER_ACTION_UP]                  = NMD_ACTION_UP,
    [NM_DISPATCHER_ACTION_PRE_DOWN]            = NMD_ACTION_PRE_DOWN,
    [NM_DISPATCHER_ACTION_DOWN]                = NMD_ACTION_DOWN,
    [NM_DISPATCHER_ACTION_VPN_PRE_UP]          = NMD_ACTION_VPN_PRE_UP,
    [NM_DISPATCHER_ACTION_VPN_UP]              = NMD_ACTION_VPN_UP,
    [NM_DISPATCHER_ACTION_VPN_PRE_DOWN]        = NMD_ACTION_VPN_PRE_DOWN,
    [NM_DISPATCHER_ACTION_VPN_DOWN]            = NMD_ACTION_VPN_DOWN,
    [NM_DISPATCHER_ACTION_DHCP_CHANGE_4]       = NMD_ACTION_DHCP4_CHANGE,
    [NM_DISPATCHER_ACTION_DHCP_CHANGE_6]       = NMD_ACTION_DHCP6_CHANGE,
    [NM_DISPATCHER_ACTION_CONNECTIVITY_CHANGE] = NMD_ACTION_CONNECTIVITY_CHANGE,
    [NM_DISPATCHER_ACTION_REAPPLY]             = NMD_ACTION_REAPPLY,
    [NM_DISPATCHER_ACTION_DNS_CHANGE]          = NMD_ACTION_DNS_CHANGE,
    [NM_DISPATCHER_ACTION_DEVICE_ADD]          = NMD_ACTION_DEVICE_ADD,
    [NM_DISPATCHER_ACTION_DEVICE_DELETE]       = NMD_ACTION_DEVICE_DELETE,
};

/* Unspecified actions use the ordinary dispatcher directories.
 * Device handlers use a separate lookup by name. */
static const char *const nm_dispatcher_action_subdirs[_NM_DISPATCHER_ACTION_NUM] = {
    [NM_DISPATCHER_ACTION_PREPARE]      = "prepare.d",
    [NM_DISPATCHER_ACTION_PRE_UP]       = "pre-up.d",
    [NM_DISPATCHER_ACTION_PRE_DOWN]     = "pre-down.d",
    [NM_DISPATCHER_ACTION_VPN_PRE_UP]   = "pre-up.d",
    [NM_DISPATCHER_ACTION_VPN_PRE_DOWN] = "pre-down.d",
};

typedef enum {
    DISPATCH_RESULT_UNKNOWN     = 0,
    DISPATCH_RESULT_SUCCESS     = 1,
    DISPATCH_RESULT_EXEC_FAILED = 2,
    DISPATCH_RESULT_FAILED      = 3,
    DISPATCH_RESULT_TIMEOUT     = 4,
} DispatchResult;

#endif /* __NM_DISPACHER_API_H__ */
