// SPDX-License-Identifier: GPL-3.0-only

#include <arpa/inet.h>

#include <stdio.h>

#include "../client/log_impl.h"
#include "sock_impl_udp.h"
#include "yakump_discovery_packets.h"
#include "yakumo_discovery_client_mem.h"
#include "yakumo_discovery_client.h"


#define YAKUMO_DISCOVERY_PORT 27314

void *create_yakumo_discovery_client(uint16_t adhocctl_port, uint16_t relay_port, char *product, char *name, bool is_server, uint64_t time_now_ms){
	struct yakumo_discovery_client *new_slot = NULL;
	for (int i = 0;i < num_slots;i++){
		if (!slots[i].slot_in_use){
			new_slot = &slots[i];
		}
	}

	if (new_slot == NULL){
		return NULL;
	}

	new_slot->adhocctl_port = adhocctl_port;
	new_slot->relay_port = relay_port;
	snprintf(new_slot->product, sizeof(new_slot->product), "%s", product);
	snprintf(new_slot->name, sizeof(new_slot->name), "%s", product);
	new_slot->is_server = is_server;
	new_slot->last_pump_ms = 0;
	new_slot->never_pumped = true;

	struct aemu_postoffice_sock_addr addr = {
		.addr = 0,
		.port = htons(YAKUMO_DISCOVERY_PORT),
	};

	new_slot->sock_fd = native_open_udp_sock(false, addr, NULL);

	if (new_slot->sock_fd < 0){
		LOG("%s: failed creating socket\n", __func__);
		return NULL;
	}

	new_slot->slot_in_use = true;

	return new_slot;
}

void update_player_count_yakumo_discovery_client(void *handle, int num_players){
	struct yakumo_discovery_client *slot = (struct yakumo_discovery_client *)handle;
	slot->num_players = num_players;
}

void query_server(void *handle, uint32_t addr){
	// TODO send query packet to server
}

void pump_yakumo_discovery_client(void *handle, uint64_t time_now_ms, struct yakumo_discovery_client_event *event){
	struct yakumo_discovery_client *slot = (struct yakumo_discovery_client *)handle;


	// TODO read server announcement and emit server event
	// TODO read query request and respond with server announcement
	// TODO send server announcement by interval
}

void destroy_yakumo_discovery_client(void *handle){
	struct yakumo_discovery_client *slot = (struct yakumo_discovery_client *)handle;

	// TODO close udp socket

	slot->slot_in_use = false;
}
