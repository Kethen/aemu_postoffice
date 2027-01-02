// SPDX-License-Identifier: GPL-3.0-only

#include <stdio.h>
#include <string.h>

#include "../client/log_impl.h"
#include "sock_impl_udp.h"
#include "yakumo_discovery_packets.h"
#include "yakumo_discovery_client_mem.h"
#include "yakumo_discovery_client.h"

#define ARRAY_SIZE(a) (sizeof(a) / sizeof(a[0]))

static const uint8_t _YAKUMO_MULTICAST_ADDR[] = {239, 255, 27, 14};
#define YAKUMO_MULTICAST_ADDR (*(uint32_t *)_YAKUMO_MULTICAST_ADDR)

void *create_yakumo_discovery_client(uint32_t *addresses, int num_addresses, int version, uint16_t port){
	if (num_addresses > 20){
		LOG("%s: can only join up to 20 multicast groups on major platforms\n", __func__);
		return NULL;
	}

	switch(version){
		case 1:{
			break;
		}
		default:{
			LOG("%s: unknown version %d\n", __func__, version);
			return NULL;
		}
	}

	struct yakumo_discovery_client *new_client = allocate_yakumo_discovery_client();

	new_client->port = port;
	new_client->version = version;
	new_client->broken = false;

	for (int i = 0;i < ARRAY_SIZE(new_client->interface_sock_fd);i++){
		new_client->interface_sock_fd[i] = -1;
	}

	new_client->main_sock_fd = -1;

	#define FAILURE_CLEANUP() { \
		for (int _i = 0;_i < ARRAY_SIZE(new_client->interface_sock_fd);_i++){ \
			if (new_client->interface_sock_fd[_i] >= 0){ \
				native_close_udp_sock(new_client->interface_sock_fd[_i]); \
			} \
		} \
		if (new_client->main_sock_fd >= 0){ \
			native_close_udp_sock(new_client->main_sock_fd); \
		} \
		free_yakumo_discovery_client(new_client); \
	}

	struct native_multicast_request multicast_requests[20] = {0};
	for (int i = 0;i < num_addresses;i++){
		struct aemu_postoffice_sock_addr addr = {
			.addr = addresses[i],
			.port = port,
		};

		new_client->interface_sock_fd[i] = native_open_udp_sock(false, true, &addr, NULL, NULL, 0);
		if (new_client->interface_sock_fd[i] == -1){
			uint8_t *addr_bytes = (uint8_t *)&addresses[i];
			LOG("%s: failed opening udp socket on %d.%d.%d.%d\n", __func__, (int)addr_bytes[0], (int)addr_bytes[1], (int)addr_bytes[2], (int)addr_bytes[3])
			FAILURE_CLEANUP();
			return NULL;
		}

		multicast_requests[i].group = YAKUMO_MULTICAST_ADDR;
		multicast_requests[i].ifaddr = addresses[i];
	}

	struct aemu_postoffice_sock_addr addr = {
		.addr = 0,
		.port = port,
	};

	new_client->main_sock_fd = native_open_udp_sock(false, true, &addr, NULL, multicast_requests, num_addresses);

	if (new_client->main_sock_fd < 0){
		LOG("%s: failed opening main udp socket\n", __func__);
		FAILURE_CLEANUP();
		return NULL;
	}

	return new_client;
}

void yakumo_discovery_client_get_event(void *handle, struct yakumo_discovery_client_event *event){
	struct yakumo_discovery_client *client = (struct yakumo_discovery_client *)handle;

	if (client->broken){
		event->type = YAKUMO_DISCOVERY_CLIENT_EVENT_ERROR;
		return;
	}

	while(true){
		char recv_buf[128] = {0};
		int recv_size = 0;
		struct aemu_postoffice_sock_addr from_addr = {0};
		struct yakumo_discovery_packet_base *base = (struct yakumo_discovery_packet_base *)recv_buf;
		struct yakumo_announcement_v1 *announcement_v1 = (struct yakumo_announcement_v1 *)recv_buf;
		bool is_unicast = false;
		bool received = false;

		for (int i = 0;i < ARRAY_SIZE(client->interface_sock_fd);i++){
			if (client->interface_sock_fd[i] == -1){
				break;
			}

			int recv_status = native_recvfrom(client->interface_sock_fd[i], recv_buf, sizeof(recv_buf), &from_addr, NULL);
			if (recv_status < 0){
				if (recv_status == AEMU_POSTOFFICE_CLIENT_SESSION_WOULD_BLOCK){
					continue;
				}
				LOG("%s: receiving from one of the multicast interfaces failed\n", __func__);
				event->type = YAKUMO_DISCOVERY_CLIENT_EVENT_ERROR;
				client->broken = true;
				return;
			}

			recv_size = recv_status;
			is_unicast = true;
			received = true;
			break;
		}

		while (!received){
			int recv_status = native_recvfrom(client->main_sock_fd, recv_buf, sizeof(recv_buf), &from_addr, NULL);
			if (recv_status < 0){
				if (recv_status == AEMU_POSTOFFICE_CLIENT_SESSION_WOULD_BLOCK){
					break;
				}
				LOG("%s: receiving from main socket failed\n", __func__);
				event->type = YAKUMO_DISCOVERY_CLIENT_EVENT_ERROR;
				client->broken = true;
				return;
			}

			recv_size = recv_status;
			// XXX this is only good enough for testing, we don't know the packet's actual destination address
			is_unicast = false;
			received = true;
			break;
		}

		if (!received){
			event->type = YAKUMO_DISCOVERY_CLIENT_EVENT_IDLE;
			return;
		}

		if (recv_size < sizeof(*base)){
			// small receive
			continue;
		}

		// we have a packet
		if (memcmp(base->magic, YAKUMO_DISCOVERY_MAGIC, 4) != 0){
			// unknown packet
			continue;
		}

		if (base->version != client->version){
			// different version
			continue;
		}

		switch(client->version){
			case 1:{
				switch(base->type){
					case YAKUMO_DISCOVERY_PACKET_TYPE_ANNOUNCEMENT:{
						if (recv_size != sizeof(*announcement_v1)){
							// bad size
							continue;
						}
						event->type = YAKUMO_DISCOVERY_CLIENT_EVENT_GAME;
						snprintf(event->game.product, sizeof(event->game.product) > sizeof(announcement_v1->product) ? sizeof(announcement_v1->product) : sizeof(event->game.product), "%s", announcement_v1->product);
						snprintf(event->game.name, sizeof(event->game.name) > sizeof(announcement_v1->name) ? sizeof(announcement_v1->name) : sizeof(event->game.name), "%s", announcement_v1->name);
						event->game.adhocctl_port = announcement_v1->adhocctl_port;
						event->game.relay_port = announcement_v1->relay_port;
						event->game.num_players = announcement_v1->num_players;
						event->game.session_id = announcement_v1->session_id;
						event->game.addr = from_addr.addr;
						event->game.is_unicast = is_unicast;
						return;
					}
					case YAKUMO_DISCOVERY_PACKET_TYPE_QUERY:{
						if (recv_size != sizeof(*base)){
							// bad size
							continue;
						}
						event->type = YAKUMO_DISCOVERY_CLIENT_EVENT_QUERY;
						event->query.addr = from_addr.addr;
						event->query.port = from_addr.port;
						return;
					}
					default:{
						// unknown packet type
						continue;
					}
				}
				break;
			}
			default:{
				LOG("%s: coding error while processing packet, debug this\n", __func__);
				event->type = YAKUMO_DISCOVERY_CLIENT_EVENT_ERROR;
				client->broken = true;
				return;
			}
		}
	}
}

bool yakumo_discovery_client_query_server(void *handle, uint32_t address, uint16_t port){
	struct yakumo_discovery_client *client = (struct yakumo_discovery_client *)handle;

	if (client->broken){
		return false;
	}

	struct aemu_postoffice_sock_addr to_addr = {
		.addr = address,
		.port = port
	};

	char send_buf[128] = {0};
	int send_size = 0;

	switch(client->version){
		case 1:{
			struct yakumo_query_v1 *packet = (struct yakumo_query_v1 *)send_buf;
			memcpy(packet->base.magic, YAKUMO_DISCOVERY_MAGIC, 4);
			packet->base.type = YAKUMO_DISCOVERY_PACKET_TYPE_QUERY;
			packet->base.version = 1;
			send_size = sizeof(*packet);

			break;
		}
		default:{
			LOG("%s: coding error while sending query, debug this\n", __func__);
			client->broken = true;
			return false;
		}
	}

	int send_status = native_sendto(client->main_sock_fd, send_buf, send_size, &to_addr, NULL);
	if (send_status < 0){
		if (send_status == AEMU_POSTOFFICE_CLIENT_SESSION_WOULD_BLOCK){
			return true;
		}
		LOG("%s: sending on main socket failed\n", __func__);
		client->broken = true;
		return false;
	}

	return true;
}

static bool send_announcement(int fd, uint32_t to_addr, uint16_t to_port, int version, const struct yakumo_discovery_client_announcement *announcement){
	struct aemu_postoffice_sock_addr addr = {
		.addr = to_addr,
		.port = to_port,
	};

	switch(version){
		case 1:{
			struct yakumo_announcement_v1 packet = {0};
			memcpy(packet.base.magic, YAKUMO_DISCOVERY_MAGIC, 4);
			packet.base.version = 1;
			packet.base.type = YAKUMO_DISCOVERY_CLIENT_EVENT_GAME;
			packet.adhocctl_port = announcement->adhocctl_port;
			packet.relay_port = announcement->relay_port;

			for (int i = 0;i < announcement->num_games;i++){
				snprintf(packet.name, sizeof(packet.name), announcement->games[i].name);
				packet.num_players = announcement->games[i].num_players > 255 ? 255 : announcement->games[i].num_players;
				packet.session_id = announcement->games[i].session_id;
				snprintf(packet.product, sizeof(packet.product), "%s", announcement->games[i].product);

				int send_status = native_sendto(fd, (const char *)&packet, sizeof(packet), &addr, NULL);
				if (send_status < 0 && send_status != AEMU_POSTOFFICE_CLIENT_SESSION_WOULD_BLOCK){
					LOG("%s: socket error while sending announcement\n");
					return false;
				}
			}
			break;
		}
		default:{
			LOG("%s: coding error while sending announcements, debug this\n", __func__);
			return false;
		}
	}

	return true;
}

bool yakumo_discovery_client_send_announcement(void *handle, const struct yakumo_discovery_client_announcement *announcement, uint32_t address, uint16_t port){
	struct yakumo_discovery_client *client = (struct yakumo_discovery_client *)handle;

	if (client->broken){
		return false;
	}

	bool send_status = send_announcement(client->main_sock_fd, address, port, client->version, announcement);
	if (!send_status){
		client->broken = true;
		return false;
	}
	return true;
}

bool yakumo_discovery_client_broadcast_announcement(void *handle, const struct yakumo_discovery_client_announcement *announcement){
	struct yakumo_discovery_client *client = (struct yakumo_discovery_client *)handle;

	if (client->broken){
		return false;
	}

	for (int i = 0;i < ARRAY_SIZE(client->interface_sock_fd);i++){
		if (client->interface_sock_fd[i] == -1){
			break;
		}

		bool send_status = send_announcement(client->interface_sock_fd[i], 0xffffffff, client->port, client->version, announcement) &&
		send_announcement(client->interface_sock_fd[i], YAKUMO_MULTICAST_ADDR, client->port, client->version, announcement);

		if (!send_status){
			client->broken = true;
			return false;
		}
	}
	return true;
}

void destroy_yakumo_discovery_client(void *handle){
	struct yakumo_discovery_client *client = (struct yakumo_discovery_client *)handle;

	for (int i = 0;i < ARRAY_SIZE(client->interface_sock_fd);i++){
		if (client->interface_sock_fd[i] == -1){
			break;
		}

		native_close_udp_sock(client->interface_sock_fd[i]);
	}

	native_close_udp_sock(client->main_sock_fd);

	free_yakumo_discovery_client(client);
}

int yakumo_discovery_client_get_ip_addresses(struct yakumo_discovery_client_adapter_ipv4 *out_buf, int num_addresses){
	_Static_assert(sizeof(struct yakumo_discovery_client_adapter_ipv4) == sizeof(struct native_adapter_ipv4), "struct yakumo_discovery_client_adapter_ipv4 and struct native_adapter_ipv4 are not the same struct\n");
	return native_get_system_ipv4((struct native_adapter_ipv4 *)out_buf, num_addresses);
}

struct network {
	uint8_t addr[4];
	int mask;
};

struct network private_networks[] = {
	{
		.addr = {10, 0, 0, 0},
		.mask = 8,
	},
	{
		.addr = {100, 64, 0, 0},
		.mask = 10,
	},
	{
		.addr = {169, 254, 0, 0},
		.mask = 16,
	},
	{
		.addr = {172, 16, 0, 0},
		.mask = 12,
	},
	{
		.addr = {192, 0, 0, 0},
		.mask = 24,
	},
	{
		.addr = {192, 168, 0, 0},
		.mask = 16,
	},
	{
		.addr = {192, 18, 0, 0},
		.mask = 15,
	}
};

static bool network_match(const struct network *network, uint32_t addr){
	int bytes_to_check = network->mask / 8;
	int bits_to_check = network->mask % 8;
	uint8_t *addr_bytes = (uint8_t *)&addr;

	if (bytes_to_check != 0){
		if (memcmp(network->addr, addr_bytes, bytes_to_check) != 0){
			return false;
		}
	}

	if (bits_to_check != 0){
		uint8_t mask = 0xff << (8 - bits_to_check);
		if ((network->addr[bytes_to_check] & mask) != (addr_bytes[bytes_to_check] & mask)){
			return false;
		}
	}

	return true;
}

bool yakumo_discovery_client_addr_is_local(uint32_t addr){
	for (int i = 0;i < ARRAY_SIZE(private_networks);i++){
		if (network_match(&private_networks[i], addr)){
			return true;
		}
	}

	return false;
}

uint32_t yakumo_discovery_client_get_return_addr(uint32_t to_addr){
	return native_get_return_ipv4(to_addr);
}
