// SPDX-License-Identifier: GPL-3.0-or-later
/* SOOD discovery (spec 4): answers 'Q' queries for the RAAT service id with a
 * unicast 'R', and announces itself with a multicast 'Q' whenever no Core is
 * connected and one might be there to hear it (sood.c, burst_gap_ms). */
#ifndef RAAT_SOOD_H
#define RAAT_SOOD_H

#include "common.h"

#include <netinet/in.h>

#define RAAT_SERVICE_ID "d7634b85-8190-470f-aa51-6cb5538dc1b9"

struct sood_kv {
	const char *key, *value;
};

/* kv: reply keys (service_id included), NULL-terminated, copied. */
int sood_start(const char *bind_addr, int port, bool join_multicast, const struct sood_kv *kv);
int sood_port(void);
/* Whether any Core has a manager connection open. Going to false starts a round
 * of announces, going to true ends it. */
void sood_core_connected(bool connected);
/* The RAATflector link is up: announce through it unless a Core is connected. */
void sood_link_up(void);
/* Feed a SOOD query reflected over L3 VPN; replies directly to core_addr (honouring _replyport). */
void sood_inject_query(const uint8_t *pkt, size_t len, const struct sockaddr_in *core_addr,
		       bool override_replyaddr);
/* Send an announce straight to a Core's UDP 9003 (used by the RAATflector client). */
void sood_send_unicast(const uint8_t *pkt, size_t len, struct in_addr core);
void sood_stop(void);

#endif
