/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Copyright (C) 2026 Red Hat, Inc.
 */

/*
 * Test dispatcher directory selection without accessing the filesystem
 * or starting the dispatcher service.
 */

#define G_LOG_DOMAIN "nm-dispatcher"

#include "libnm-client-aux-extern/nm-default-client.h"

#include "libnm-glib-aux/nm-test-utils.h"

/* collect dir paths tried by dispatcher */
static GPtrArray *opened_dirs;

static GDir *
mock_g_dir_open(const char *path, guint flags, GError **error)
{
    g_assert_nonnull(opened_dirs);
    g_assert_cmpuint(flags, ==, 0);
    g_ptr_array_add(opened_dirs, g_strdup(path));
    g_set_error_literal(error, G_FILE_ERROR, G_FILE_ERROR_NOENT, "g_dir_open() is mocked in test");
    return NULL;
}

/* Include the dispatcher implementation with directory access mocked and
 * its main() renamed to avoid conflicting with the test entry point.
 */
#define g_dir_open mock_g_dir_open
#define main       dispatcher_main
int dispatcher_main(int argc, char **argv);
#include "../nm-dispatcher.c"
#undef main
#undef g_dir_open

static void
test_prepare_dirs(void)
{
    Request request = {
        .action = NMD_ACTION_PREPARE,
    };

    opened_dirs = g_ptr_array_new_with_free_func(g_free);

    g_assert_null(find_scripts(&request, NULL));
    g_assert_cmpuint(opened_dirs->len, ==, 2);
    g_assert_cmpstr(opened_dirs->pdata[0], ==, NMLIBDIR "/dispatcher.d/prepare.d");
    g_assert_cmpstr(opened_dirs->pdata[1], ==, NMCONFDIR "/dispatcher.d/prepare.d");

    nm_clear_pointer(&opened_dirs, g_ptr_array_unref);
}

NMTST_DEFINE();

int
main(int argc, char **argv)
{
    nmtst_init(&argc, &argv, TRUE);
    g_test_add_func("/dispatcher/prepare/dirs", test_prepare_dirs);
    return g_test_run();
}
