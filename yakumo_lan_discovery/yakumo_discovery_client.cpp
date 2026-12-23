// SPDX-License-Identifier: GPL-3.0-only

#include <stdio.h>

#include <stdexcept>

#include "../server_cpp/common.h"
#include "../server_cpp/native_socket.h"
#include "yakumo_discovery_client.h"
#include "yakumo_discovery_client_cpp.h"

using namespace aemu_postoffice_server;

namespace yakumo_discovery_client{

static std::vector<std::string> _get_system_addresses(bool local_only){
	std::vector<uint32_t> addresses(256);

	int num_addresses = yakumo_discovery_client_get_ip_addresses(addresses.data(), addresses.size());

	std::vector<std::string> ret;
	for (int i = 0;i < num_addresses;i++){
		if (local_only && yakumo_discovery_client_addr_is_local(addresses[i])){
			continue;
		}

		char address_buf[128] = {0};
		uint8_t *address_bytes = (uint8_t *)&addresses[i];
		snprintf(address_buf, sizeof(address_buf), "%d.%d.%d.%d", (int)address_buf[0], (int)address_buf[1], (int)address_buf[2], (int)address_buf[3]);
		ret.push_back(std::string(address_buf));
	}

	return ret;
}

std::vector<std::string> get_system_addresses(){
	return _get_system_addresses(false);
}

std::vector<std::string> get_system_local_addresses(){
	return _get_system_addresses(true);
}

struct outgoing_announcement announcements_from_snapshot(const struct aemu_postoffice_adhocctl_server::snapshot &snapshot, const struct aemu_postoffice_adhocctl_server::game_db &game_db, const struct aemu_postoffice_server::config &config){
	struct outgoing_announcement ret;
	ret.adhocctl_port = config.adhocctl_port;
	ret.relay_port = config.port;

	for (auto &game : snapshot.games){
		struct outgoing_announcement_game new_game;
		auto name = game_db.names.find(game.game_code);
		char name_buf[128] = {0};
		std::string name_from_db;
		if (name != game_db.names.end()){
			name_from_db = name->second;
		} else {
			name_from_db = game.game_code;
		}
		snprintf(name_buf, sizeof(name_buf), "%s (%s)", config.metadata_name.c_str(), name_from_db.c_str());

		new_game.name = std::string(name_buf);
		new_game.product = game.game_code;
		new_game.num_players = 0;
		for (auto &group : game.groups){
			new_game.num_players += group.members.size();
		}

		ret.games.push_back(new_game);
	}

	return ret;
}

static std::list<uint32_t> get_broadcast_addresses(const std::string &bind_address){
	std::list<uint32_t> broadcast_addresses;

	uint8_t ipv6_bytes[16] = {0};
	AddrFamily addr_family = get_ip6_bytes(bind_address, ipv6_bytes);

	this->config = config;

	if (addr_family == AddrFamily::UNKNOWN){
		return broadcast_addresses;
	}

	std::vector<uint32_t> addresses(256);
	int num_addresses = yakumo_discovery_client_get_ip_addresses(addresses.data(), sizeof(addresses);

	static const uint8_t ipv6_any[16] = {0};
	static const uint8_t ipv4_in_ipv6_bytes[] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};

	bool is_any = false;
	if (memcmp(ipv6_bytes, ipv4_in_ipv6_bytes, sizeof(ipv4_in_ipv6_bytes)) == 0){
		uint32_t ipv4 = *(uint32_t *)&ipv6_bytes[12];
		if (ipv4 == 0){
			is_any = true;
		} else if (yakumo_discovery_client_addr_is_local(ipv4)){
			for (int i = 0;i < num_addresses;i++){
				if (ipv4 == addresses[i]){
					broadcast_addresses.push_back(ipv4);
					break;
				}
			}
		}
	} else if (memcmp(ipv6_bytes, ipv6_any, 16) == 0){
		is_any = true;
	}

	if (is_any){
		for (int i = 0;i < num_addresses;i++){
			if (yakumo_discovery_client_addr_is_local(addresses[i])){
				broadcast_addresses.push_back(addresses[i]);
			}
		}
	}

	return broadcast_addresses;
}

Client::Client(struct aemu_postoffice_server::config &config){
	broadcast_addresses = get_broadcast_addresses(config.ip_addr);
	this->config = config;
}

}
