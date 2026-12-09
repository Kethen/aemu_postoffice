// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <stdint.h>

#pragma pack(push, 1)

// see https://github.com/TeamGDB/Yakumo/blob/b63d652d1fa79dcc8a3e392f2cbb27e3d985f7f4/profiles/mhp3rd/host/adhoc/discovery.cpp

// numbers are little endian, https://github.com/TeamGDB/Yakumo/blob/b63d652d1fa79dcc8a3e392f2cbb27e3d985f7f4/profiles/mhp3rd/host/adhoc/protocol.hpp

enum yakumo_discovery_packet_type{
	YAKUMO_DISCOVERY_PACKET_TYPE_ANNOUNCEMENT = 1,
	YAKUMO_DISCOVERY_PACKET_TYPE_QUERY = 2,
};

#define YAKUMO_DISCOVERY_MAGIC "YKAH"

struct yakumo_discovery_packet_base{
	char magic[4]; // Y A K U
	uint8_t version;
	uint8_t type;
};

struct yakumo_announcement_v1{
	struct yakumo_discovery_packet_base base;
	uint16_t adhocctl_port;
	uint16_t relay_port;
	uint8_t num_players; // not particularly suitable for a public adhoc server, too small, 1k+ players on a server has been observed in the past
	uint8_t padding;
	uint32_t session_id; // random number, need to reroll on conflict detection
	char product[10];
	char name[32];
};

struct yakumo_query_v1{
	struct yakumo_discovery_packet_base base;
};

#pragma pack(pop)
