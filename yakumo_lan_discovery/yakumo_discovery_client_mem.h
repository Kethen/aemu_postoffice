// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <stdint.h>
#include <stdbool.h>

#include "yakumo_discovery_packets.h"
#include "yakump_discovery_client.h"

struct yakumo_discovery_client{
	bool slot_in_use;
	uint16_t adhocctl_port;
	uint16_t relay_port;
	char name[32];
	bool is_server;
	uint64_t last_announce_ms;
	bool never_announced;
	int sock_fd;
	int version;
	bool broken;
	bool broadcast;
};

extern const int num_slots;
extern struct yakumo_discovery_client *const slots;
