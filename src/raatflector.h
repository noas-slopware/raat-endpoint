// SPDX-License-Identifier: GPL-3.0-or-later
/* Optional RAATflector client (ENABLE_RAATFLECTOR): receives reflected SOOD
 * queries from a RAATflector server over an L3 VPN (e.g. Tailscale) and feeds
 * them to sood_inject_query() so replies go directly to the Core over L3. The
 * other way round it hands our announces to the server. */
#ifndef RAAT_RAATFLECTOR_H
#define RAAT_RAATFLECTOR_H

#include "common.h"

#ifdef ENABLE_RAATFLECTOR

int raatflector_start(const char *server, const char *token);
void raatflector_stop(void);
/* the link to the server is up */
bool raatflector_active(void);
/* Pass one of our announces on (sood.c). Does nothing while the link is down. */
void raatflector_announce(const uint8_t *pkt, size_t len);

#else

static inline int raatflector_start(const char *server, const char *token)
{
	(void)server;
	(void)token;
	LOGE("[raatflector] not enabled in this build (rebuild with RAATFLECTOR=1)");
	return -1;
}
static inline void raatflector_stop(void) {}
static inline bool raatflector_active(void) { return false; }
static inline void raatflector_announce(const uint8_t *pkt, size_t len)
{
	(void)pkt;
	(void)len;
}

#endif /* ENABLE_RAATFLECTOR */
#endif
