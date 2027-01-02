// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "../client/postoffice_client.h"

#include <stdint.h>

struct native_multicast_request{
	uint32_t group; // network order
	uint32_t ifaddr; // network order
};

int native_open_udp_sock(bool ipv6, bool broadcast, const struct aemu_postoffice_sock_addr *addr4, const struct aemu_postoffice_sock6_addr *addr6, struct native_multicast_request *multicast_requests, int num_multicast_requests);
int native_recvfrom(int fd, char *buf, int size, struct aemu_postoffice_sock_addr *addr4, struct aemu_postoffice_sock6_addr *addr6);
int native_sendto(int fd, const char *buf, int size, const struct aemu_postoffice_sock_addr *addr4, const struct aemu_postoffice_sock6_addr *addr6);
int native_close_udp_sock(int fd);

struct native_adapter_ipv4{
	uint32_t addr;
	char adapter_name[256];
	uint8_t mac_addr[6];
};

int native_get_system_ipv4(struct native_adapter_ipv4 *out_buf, int num_addresses); // returns -1 on error, otherwise number of addresses filled into the out buffer
uint32_t native_get_return_ipv4(uint32_t to_addr);
