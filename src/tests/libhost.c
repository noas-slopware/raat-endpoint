// SPDX-License-Identifier: GPL-3.0-or-later
/* A host application for libraat-endpoint.so, for test_core_restart.py: runs an
 * endpoint in-process and stops and starts it again for every line on stdin.
 * usage: libhost <data dir> <fixture> <null sink dir> [raatflector server]
 *        libhost <data dir> pipewire */
#include "raat_endpoint.h"

#include <stdio.h>
#include <string.h>

static void on_log(int level, const char *msg, void *ud)
{
	(void)level;
	(void)ud;
	fprintf(stderr, "%s\n", msg);
}

int main(int argc, char **argv)
{
	raat_endpoint_config_t cfg;
	char line[16];
	if (argc < 3)
		return 2;
	raat_endpoint_config_init(&cfg);
	cfg.data_dir = argv[1];
	cfg.log_level = RAAT_LOG_DEBUG;
	cfg.log_cb = on_log;
	if (!strcmp(argv[2], "pipewire")) {
		cfg.backend = RAAT_BACKEND_PIPEWIRE;
	} else if (argc > 3) {
		cfg.fixture_path = argv[2];
		cfg.null_sink_dir = argv[3];
		cfg.raatflector_server = argv[4]; /* argv ends with NULL */
	} else {
		return 2;
	}
	do {
		if (raat_endpoint_start(&cfg) != 0)
			return 1;
		puts("READY");
		fflush(stdout);
		char *more = fgets(line, sizeof line, stdin);
		raat_endpoint_stop();
		if (!more)
			break;
	} while (1);
	return 0;
}
