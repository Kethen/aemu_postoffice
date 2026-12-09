// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <stdint.h>
#include <stdbool.h>

#include "yakumo_discovery_packets.h"
#include "yakumo_discovery_client.h"

struct yakumo_discovery_client{
	uint16_t port;
	int main_sock_fd;
	int interface_sock_fd[20];
	int version;
	bool broken;
};

struct yakumo_discovery_client *allocate_yakumo_discovery_client();
void free_yakumo_discovery_client(struct yakumo_discovery_client *client);
