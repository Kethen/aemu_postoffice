// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <stdint.h>

enum yakumo_discovery_client_event_type{
	YAKUMO_DISCOVERY_CLIENT_EVENT_IDLE; // the pump thread can take a short break
	YAKUMO_DISCOVERY_CLIENT_EVENT_KEEP_GOING; // while there's no event, the pump should keep going without pausing
	YAKUMO_DISCOVERY_CLIENT_EVENT_SERVER; // there's a yakumo_discovery_client_event_server event
	YAKUMO_DISCOVERY_CLIENT_EVENT_ERROR; // the udp socket errored, you destroy then recreate the client
};

struct yakumo_discovery_client_event_server{
	char product[10];
	char name[32];
	uint16_t adhocctl_port;
	uint16_t relay_port;
};

struct yakumo_discovery_client_event{
	enum yakumo_discovery_client_event_type type;
	struct yakumo_discovery_client_event_server server;
};

// client create/destroy is not thread safe, do not do that in multiple threads

#ifdef __cplusplus
extern "C" {
#endif

void *create_yakumo_discovery_client(uint16_t adhocctl_port, uint16_t relay_port, char *product, char *name, bool is_server); // 9 bytes + 1 null termination product, 31 bytes + 1 null termination name
void update_player_count_yakumo_discovery_client(void *handle, int num_players);
void query_server(void *handle, uint32_t addr); // net order ipv4 addr
void pump_yakumo_discovery_client(void *handle, struct yakumo_discovery_client_event *event);
void destroy_yakumo_discovery_client(void *handle);

#ifdef __cplusplus
}
#endif
