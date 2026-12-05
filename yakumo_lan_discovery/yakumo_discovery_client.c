// SPDX-License-Identifier: GPL-3.0-only

#include <arpa/inet.h>

#include <stdio.h>

#include "../client/log_impl.h"
#include "sock_impl_udp.h"
#include "time_impl.h"
#include "yakump_discovery_packets.h"
#include "yakumo_discovery_client_mem.h"
#include "yakumo_discovery_client.h"


#define YAKUMO_DISCOVERY_PORT 27314
#define YAKUMO_DISCOVERY_INTERVAL_MS 1000
// XXX not sure if I should deal with multicasting here, or just go for bind + broadcast, and leave it as one client per bind()
static const uint8_t _YAKUMO_MULTICAST_ADDR[] = {239, 255, 27, 14};
#define YAKUMO_MULTICAST_ADDR (*(uint32_t *)_YAKUMO_MULTICAST_ADDR);

void *create_yakumo_discovery_client(int bind_addr, bool broadcast, uint16_t adhocctl_port, uint16_t relay_port, char *name, int version){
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
	snprintf(new_slot->name, sizeof(new_slot->name), "%s", product);
	new_slot->is_server = is_server;
	new_slot->last_announce_ms = 0;
	new_slot->never_announced = true;
	new_slot->version = version;
	new_slot->broken = false;
	new_slot->broadcast = broadcast;

	struct aemu_postoffice_sock_addr addr = {
		.addr = bind_addr,
		.port = htons(YAKUMO_DISCOVERY_PORT),
	};

	new_slot->sock_fd = native_open_udp_sock(false, broadcast, addr, NULL);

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

static bool send_announcements(int fd, uint32_t to_addr, uint16_t to_port, struct yakumo_discovery_client_announcement_game *games, int num_games, int version, int adhocctl_port, int relay_port const char *name){
	struct aemu_postoffice_sock_addr addr = {
		.addr = to_addr,
		.port = to_port
	};

	switch(version){
		case 1:{
			struct yakumo_announcement_v1 announcement = {0};
			memcpy(announcement.base.magic, YAKUMO_DISCOVERY_MAGIC, 4);
			announcement.base.version = 1;
			announcement.base.type = YAKUMO_DISCOVERY_PACKET_TYPE_ANNOUNCEMENT;
			announcement.adhocctl_port = adhocctl_port;
			announcement.relay_port = relay_port;
			announcement.padding = 0;
			snprintf(announcement.name, sizeof(announcement.name), "%s", name);

			for (int i = 0;i < num_games;i++){
				announcement.num_players = games[i].num_players > 255 ? 255 : games[i].num_players;
				announcement.session_id = games[i].session_id;
				memcpy(announcement.product, games[i].product, sizeof(announcement.product));

				int send_status = native_sendto((const char *)&announcement, sizeof(announcement), &addr, NULL);
				// let would block slip in this case, the udp packet could have been dropped by network anyway
				if (send_status != AEMU_POSTOFFICE_CLIENT_SESSION_WOULD_BLOCK && send_status != sizeof(announcement)){
					LOG("%s: announcement send failed\n", __func__);
					return false;
				}
			}
			break;
		}
		default:{
			LOG("%s: unknown version %d, no annoucements were sent\n", __func__, version);
			return false;
		}
	}

	return true;
}

void pump_yakumo_discovery_client(void *handle, struct yakumo_discovery_client_event *event, struct yakumo_discovery_client_announcement_game *games, int num_games){
	struct yakumo_discovery_client *slot = (struct yakumo_discovery_client *)handle;

	if (slot->broken){
		event->type = YAKUMO_DISCOVERY_CLIENT_EVENT_ERROR;
		return;
	}

	if (games != NULL && slot->broadcast){
		uint64_t now = now_ms();
		if (now - slot->last_announce_ms >= YAKUMO_DISCOVERY_INTERVAL_MS || slot->never_announced){
			bool send_status = send_announcements(slot->sock_fd, INADDR_BROADCAST, YAKUMO_DISCOVERY_PORT, games, num_games, slot->version, slot->adhocctl_port, slot->relay_port, slot->name);
			if (!send_status){
				event->type = YAKUMO_DISCOVERY_CLIENT_EVENT_ERROR;
				slot->broken = true;
				LOG("%s: client flagged as broken with announcement sending failure\n", __func__);
				return;
			}
			slot->never_announced = false;
			slot->last_announce_ms = now;
		}
	}

	int packet_processed = 0;
	while (true){
		struct aemu_postoffice_sock_addr from_addr = {0};
		const char recv_buf[128];
		struct yakumo_discovery_packet_base *base_packet = (struct yakumo_discovery_packet_base *)recv_buf;
		struct yakumo_announcement_v1 *v1_announcement = (struct yakumo_announcement_v1 *)recv_buf;

		int recv_status = native_recvfrom(slot->sock_fd, recv_buf, sizeof(recv_buf), &from_addr, NULL);
		if (recv_status == AEMU_POSTOFFICE_CLIENT_SESSION_WOULD_BLOCK){
			if (packet_processed == 0) {
				event->type = YAKUMO_DISCOVERY_CLIENT_EVENT_IDLE;
			} else {
				event->type = YAKUMO_DISCOVERY_CLIENT_EVENT_KEEP_GOING;
			}
			return;
		} else if (recv_status < 0){
			event->type = YAKUMO_DISCOVERY_CLIENT_EVENT_ERROR;
			slot->broken = true;
			LOG("%s: client flagged as broken with announcement receiving failure\n", __func__);
			return;
		}

		packet_processed++;

		if (recv_status < sizeof(struct yakumo_discovery_packet_base)){
			// unknown packet
			continue;
		}

		if (memcmp(base_packet->magic, YAKUMO_DISCOVERY_MAGIC, 4) != 0){
			// unknown packet
			continue;
		}

		if (base_packet->version != slot->version){
			// different version
			continue;
		}

		switch(base_packet->version){
			case 1:{
				switch(base_packet->type){
					case YAKUMO_DISCOVERY_PACKET_TYPE_ANNOUNCEMENT:{
						if (recv_status < sizeof(struct yakumo_announcement_v1)){
							// too small
							continue;
						}
						event->type = YAKUMO_DISCOVERY_CLIENT_EVENT_GAME;
						memcpy(event->game->product, yakumo_announcement_v1->product, sizeof(event->game->product));
						memcpy(event->game->name, yakumo_announcement_v1->name, sizeof(event->game->name));
						event->game->adhocctl_port = yakumo_announcement_v1->adhocctl_port;
						event->game->relay_port = yakumo_announcement_v1->relay_port;
						event->game->num_players = yakumo_announcement_v1->num_players;
						event->game->session_id = yakumo_announcement_v1->session_id;
						event->game->addr = from_addr.addr;
						return;
					}
					case YAKUMO_DISCOVERY_PACKET_TYPE_QUERY:{
						if (game == NULL){
							continue;
						}
						bool send_status = send_announcements(slot->sock_fd, from_addr.addr, from_addr.port, games, num_games, slot->version, slot->adhocctl_port, slot->relay_port, slot->name);
						continue;
					}
					default:{
						// unknown packet
						continue;
					}
				}
				break;
			}
			default:{
				// unknown version
				continue;
			}
		}
	}
}

void destroy_yakumo_discovery_client(void *handle){
	struct yakumo_discovery_client *slot = (struct yakumo_discovery_client *)handle;

	native_close_udp_sock(slot->sock_fd);

	slot->slot_in_use = false;
}
