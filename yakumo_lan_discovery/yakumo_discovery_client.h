// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <stdint.h>

#define YAKUMO_DISCOVERY_PORT 27314

enum yakumo_discovery_client_event_type{
	YAKUMO_DISCOVERY_CLIENT_EVENT_IDLE, // there is no event, check again later
	YAKUMO_DISCOVERY_CLIENT_EVENT_GAME, // there's a yakumo_discovery_client_event_game event
	YAKUMO_DISCOVERY_CLIENT_EVENT_QUERY, // there's a yakumo_discovery_client_event_query event
	YAKUMO_DISCOVERY_CLIENT_EVENT_ERROR, // the udp socket errored, you destroy then recreate the client
};

struct yakumo_discovery_client_event_game{
	char product[10]; // null temrinated
	char name[32]; // null terminated
	uint16_t adhocctl_port;
	uint16_t relay_port;
	int num_players;
	uint32_t session_id;
	uint32_t addr; // network order ipv4
	bool is_unicast; // XXX this is only good enough for testing, any packets arriving at the main socket will be assumed broadcast/unicast, and even more irregular on windows
};

struct yakumo_discovery_client_event_query{
	uint32_t addr; // network order ipv4
	uint16_t port; // network order
};

struct yakumo_discovery_client_event{
	enum yakumo_discovery_client_event_type type;
	struct yakumo_discovery_client_event_game game;
	struct yakumo_discovery_client_event_query query;
};

struct yakumo_discovery_client_announcement_game{
	char name[32]; // null terminated
	int num_players;
	char product[10]; // null terminated
	uint32_t session_id;
};

struct yakumo_discovery_client_announcement{
	int adhocctl_port;
	int relay_port;
	int num_games;
	struct yakumo_discovery_client_announcement_game games[0];
};

// client create/destroy is not thread safe, do not do that in multiple threads

#ifdef __cplusplus
extern "C" {
#endif

// if the address list changes, or the get_event gives an error event, recreate the client

void *create_yakumo_discovery_client(uint32_t *addresses, int num_addresses, int version, uint16_t port); // network order addresses and port
void yakumo_discovery_client_get_event(void *handle, struct yakumo_discovery_client_event *event);
bool yakumo_discovery_client_query_server(void *handle, uint32_t address, uint16_t port); // net order ipv4 addr, requests the other side to unicast an announcement
bool yakumo_discovery_client_send_announcement(void *handle, const struct yakumo_discovery_client_announcement *announcement, uint32_t address, uint16_t port); // net order ipv4 addr and port
bool yakumo_discovery_client_broadcast_announcement(void *handle, const struct yakumo_discovery_client_announcement *announcement); // send announcement out on broadcast and multicast
void destroy_yakumo_discovery_client(void *handle);

struct yakumo_discovery_client_adapter_ipv4{
	uint32_t addr;
	char adapter_name[256];
	uint8_t mac_addr[6];
};

// helper functions to grab a list of local ip addresses on the system
int yakumo_discovery_client_get_ip_addresses(struct yakumo_discovery_client_adapter_ipv4 *out_buf, int num_addresses); // -1 on error, otherwise number of addresses filled into the buffer, addresses are net ordered
bool yakumo_discovery_client_addr_is_local(uint32_t addr); // expected net ordered address
uint32_t yakumo_discovery_client_get_return_addr(uint32_t to_addr);

#ifdef __cplusplus
}
#endif
