// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <stdint.h>

enum yakumo_discovery_client_event_type{
	YAKUMO_DISCOVERY_CLIENT_EVENT_IDLE; // the pump thread can take a short break
	YAKUMO_DISCOVERY_CLIENT_EVENT_KEEP_GOING; // while there's no event, the pump should keep going without pausing
	YAKUMO_DISCOVERY_CLIENT_EVENT_GAME; // there's a yakumo_discovery_client_event_server event
	YAKUMO_DISCOVERY_CLIENT_EVENT_ERROR; // the udp socket errored, you destroy then recreate the client
};

struct yakumo_discovery_client_event_game{
	char product[10];
	char name[32];
	uint16_t adhocctl_port;
	uint16_t relay_port;
	int num_players;
	uint32_t session_id;
	uint32_t addr; // network order ipv4
};

struct yakumo_discovery_client_event{
	enum yakumo_discovery_client_event_type type;
	struct yakumo_discovery_client_event_game game;
};

struct yakumo_discovery_client_announcement_game{
	int num_players;
	char product[10];
	uint32_t session_id;
};

// client create/destroy is not thread safe, do not do that in multiple threads

#ifdef __cplusplus
extern "C" {
#endif

void *create_yakumo_discovery_client(int bind_addr, bool broadcast, uint16_t adhocctl_port, uint16_t relay_port, char *name, int version); // bind_addr in network order ipv4, 31 bytes + 1 null termination name
void query_server(void *handle, uint32_t addr); // net order ipv4 addr
void pump_yakumo_discovery_client(void *handle, struct yakumo_discovery_client_event *event, struct yakumo_discovery_client_announcement_game *games, int num_games); // games can be set to NULL, when games array is not NULL, it has to stay consistent during pumping. When games array is set to NULL, no announcements will be made. The client does not manage the games array memory.
void destroy_yakumo_discovery_client(void *handle);

#ifdef __cplusplus
}
#endif
