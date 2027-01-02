// SPDX-License-Identifier: GPL-3.0-only

#include <stdio.h>
#include <string.h>

#include <stdexcept>
#include <random>

#include "../server_cpp/native_socket.h"
#include "../server_cpp/common.h"
#include "log.h"
#include "yakumo_discovery_client.h"
#include "yakumo_discovery_client_cpp.h"

#define DEFAULT_ADHOCCTL_CHANNEL 11
#define SHOW_CHANNEL 0
#define SHOW_GAME_NAME 0
#define GLOBAL_MAX_NUM_ANNOUNCEMENTS 8192
#define AEMU_PRODUCT "AEMU01234"

using namespace aemu_postoffice_server;

namespace yakumo_discovery_client{

static std::string get_address_string(uint32_t addr){
	uint8_t *addr_bytes = (uint8_t *)&addr;
	char addr_buf[128] = {0};
	snprintf(addr_buf, sizeof(addr_buf), "%d.%d.%d.%d", addr_bytes[0], addr_bytes[1], addr_bytes[2], addr_bytes[3]);
	return std::string(addr_buf);
}

static std::string make_game_key(const std::string &product, int channel){
	char key_buf[128] = {0};
	snprintf(key_buf, sizeof(key_buf), "%s_%d", product.c_str(), channel);
	return std::string(key_buf);
}

struct outgoing_announcement announcements_from_snapshot(const struct aemu_postoffice_adhocctl_server::snapshot &snapshot, const struct aemu_postoffice_adhocctl_server::game_db &game_db, const struct aemu_postoffice_server::config &config){
	struct outgoing_announcement ret;
	ret.adhocctl_port = config.adhocctl_port;
	ret.relay_port = config.port;

	std::unordered_set<std::string> forced_products = config.yakumo_discovery_force_broadcast_games;

	int total_players = 0;
	for (auto &game : snapshot.games){
		std::string name_from_db = game.first;
		auto name = game_db.names.find(game.first);
		if (name != game_db.names.end()){
			name_from_db = name->second;
		}

		forced_products.erase(game.first);

		std::unordered_map<int, struct outgoing_announcement_game> new_games;

		for (auto &group : game.second.groups){
			auto existing_game = new_games.find(group.second.channel);
			if (existing_game != new_games.end()){
				existing_game->second.num_players += group.second.members.size();
				total_players += group.second.members.size();
				continue;
			}

			struct outgoing_announcement_game new_game;
			#if SHOW_GAME_NAME
			char name_buf[128] = {0};
				#if SHOW_CHANNEL
				snprintf(name_buf, sizeof(name_buf), "%s (%s - %d)", config.metadata_name.c_str(), name_from_db.c_str(), group.second.channel);
				#else
				snprintf(name_buf, sizeof(name_buf), "%s (%s)", config.metadata_name.c_str(), name_from_db.c_str());
				#endif
			new_game.name = std::string(name_buf);
			#else
			new_game.name = config.metadata_name;
			#endif

			new_game.product = game.first;
			new_game.num_players = group.second.members.size();
			new_game.channel = group.second.channel;

			new_games.insert_or_assign(group.second.channel, new_game);
			total_players += group.second.members.size();
		}

		for (auto &new_game : new_games){
			ret.games.push_back(new_game.second);
		}
	}

	for (auto &product : forced_products){
		std::string name_from_db = product;
		auto name = game_db.names.find(product);
		if (name != game_db.names.end()){
			name_from_db = name->second;
		}

		std::string key = make_game_key(product, DEFAULT_ADHOCCTL_CHANNEL);

		struct outgoing_announcement_game new_game;
		#if SHOW_GAME_NAME
		char name_buf[128] = {0};
			#if SHOW_CHANNEL
			snprintf(name_buf, sizeof(name_buf), "%s (%s - %d)", config.metadata_name.c_str(), name_from_db.c_str(), DEFAULT_ADHOCCTL_CHANNEL);
			#else
			snprintf(name_buf, sizeof(name_buf), "%s (%s)", config.metadata_name.c_str(), name_from_db.c_str());
			#endif
		new_game.name = std::string(name_buf);
		#else
		new_game.name = config.metadata_name;
		#endif

		new_game.product = product;
		new_game.num_players = 0;
		new_game.channel = DEFAULT_ADHOCCTL_CHANNEL;

		ret.games.push_back(new_game);
	}

	struct outgoing_announcement_game new_game;
	new_game.name = config.metadata_name;
	new_game.product = AEMU_PRODUCT;
	new_game.channel = DEFAULT_ADHOCCTL_CHANNEL;
	new_game.num_players = total_players;

	ret.games.push_back(new_game);

	return ret;
}

static std::unordered_set<uint32_t> get_broadcast_addresses(const std::string &bind_address){
	std::unordered_set<uint32_t> broadcast_addresses;

	uint8_t ipv6_bytes[16] = {0};
	AddrFamily addr_family = get_ip6_bytes(bind_address, ipv6_bytes);

	if (addr_family == AddrFamily::UNKNOWN){
		return broadcast_addresses;
	}

	std::vector<struct yakumo_discovery_client_adapter_ipv4> addresses(256);
	int num_addresses = yakumo_discovery_client_get_ip_addresses(addresses.data(), addresses.size());

	static const uint8_t ipv6_any[16] = {0};
	static const uint8_t ipv4_in_ipv6_bytes[] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};

	bool is_any = false;
	if (memcmp(ipv6_bytes, ipv4_in_ipv6_bytes, sizeof(ipv4_in_ipv6_bytes)) == 0){
		uint32_t ipv4 = *(uint32_t *)&ipv6_bytes[12];
		if (ipv4 == 0){
			is_any = true;
		} else if (yakumo_discovery_client_addr_is_local(ipv4)){
			for (int i = 0;i < num_addresses;i++){
				if (ipv4 == addresses[i].addr){
					broadcast_addresses.insert(ipv4);
					break;
				}
			}
		}
	} else if (memcmp(ipv6_bytes, ipv6_any, sizeof(ipv6_any)) == 0){
		is_any = true;
	}

	if (is_any){
		for (int i = 0;i < num_addresses;i++){
			if (yakumo_discovery_client_addr_is_local(addresses[i].addr)){
				broadcast_addresses.insert(addresses[i].addr);
			}
		}
	}

	return broadcast_addresses;
}

static std::unordered_set<uint32_t> parse_broadcast_addresses(const std::unordered_set<std::string> &broadcast_addresses_override){
	std::unordered_set<uint32_t> ret;
	for (const auto &address : broadcast_addresses_override){
		uint8_t addr_buf[16] = {0};
		AddrFamily addr_family = get_ip6_bytes(address, addr_buf);
		if (addr_family != AddrFamily::IPV4){
			continue;
		}
		ret.insert(*(uint32_t *)&addr_buf[12]);
	}
	return ret;
}

static uint16_t _htons(uint16_t host){
	uint8_t *host_bytes = (uint8_t *)&host;
	uint16_t ret = 0;
	uint8_t *ret_bytes = (uint8_t *)&ret;
	ret_bytes[0] = host_bytes[1];
	ret_bytes[1] = host_bytes[0];
	return ret;
}

Client::Client(const struct aemu_postoffice_server::config &config, bool override_broadcast_addresses, const std::unordered_set<std::string> &broadcast_addresses_override){
	if (override_broadcast_addresses){
		broadcast_addresses = parse_broadcast_addresses(broadcast_addresses_override);
	} else {
		broadcast_addresses = get_broadcast_addresses(config.ip_addr);
	}

	std::vector<uint32_t> broadcast_address_vector(broadcast_addresses.size());
	int offset = 0;
	for (const auto &broadcast_address : broadcast_addresses){
		broadcast_address_vector[offset] = broadcast_address;
		offset++;
	}
	std::string address_log("YAKUMO LAN DISCOVERY: broadcasting on ");
	for (const auto &broadcast_address : broadcast_addresses){
		address_log = address_log + get_address_string(broadcast_address) + " ";
	}
	LOG("%s\n", address_log.c_str());

	this->config = config;
	last_broadcast = std::chrono::high_resolution_clock::now();

	c_client = create_yakumo_discovery_client(broadcast_address_vector.data(), broadcast_address_vector.size(), 1, _htons(config.yakumo_discovery_port));
	if (c_client == NULL){
		LOG("YAKUMO LAN DISCOVERY: c client creation failed\n");
		dead = true;
	}
}

static uint32_t next_session_id(){
	static uint32_t next_session_id = 0;
	static std::default_random_engine generator;
	static std::uniform_int_distribution<int> distribution(1, 1000);
	next_session_id += distribution(generator);
	return next_session_id;
}

void Client::update_outgoing_announcement(const struct outgoing_announcement &outgoing_announcement){
	this->outgoing_announcement.adhocctl_port = outgoing_announcement.adhocctl_port;
	this->outgoing_announcement.relay_port = outgoing_announcement.relay_port;

	std::map<std::string, const struct outgoing_announcement_game *> games_indexed;

	for (auto &game : outgoing_announcement.games){
		games_indexed.insert_or_assign(make_game_key(game.product, game.channel), &game);
	}

	std::list<std::string> remove_ids;
	std::list<uint32_t> remove_session_ids;
	for (const auto &existing_game : this->outgoing_announcement.games){
		if (games_indexed.find(existing_game.first) == games_indexed.end()){
			remove_ids.push_back(existing_game.first);
			remove_session_ids.push_back(existing_game.second.session_id);
		}
	}

	for (const auto &remove_id : remove_ids){
		this->outgoing_announcement.games.erase(remove_id);
	}

	for (const auto &remove_session_id : remove_session_ids){
		this->outgoing_announcement_lookup.erase(remove_session_id);
	}

	this->outgoing_announcement.adhocctl_port = outgoing_announcement.adhocctl_port;
	this->outgoing_announcement.relay_port = outgoing_announcement.relay_port;

	for (auto &to_update_game : games_indexed){
		auto existing_game = this->outgoing_announcement.games.find(to_update_game.first);
		if (existing_game == this->outgoing_announcement.games.end()){
			struct outgoing_announcement_game_internal new_game;
			new_game.game = *to_update_game.second;

			// escape hatch for a targetted DOS attack
			if (incoming_announcements.size() + outgoing_announcement.games.size() >= (uint64_t)GLOBAL_MAX_NUM_ANNOUNCEMENTS){
				incoming_announcements.clear();
			}

			new_game.session_id = next_session_id();
			while (outgoing_announcement_lookup.find(new_game.session_id) != outgoing_announcement_lookup.end() ||
				incoming_announcements.find(new_game.session_id) != incoming_announcements.end()
			){
				new_game.session_id = next_session_id();
			}
			this->outgoing_announcement.games.insert_or_assign(to_update_game.first, new_game);
			outgoing_announcement_lookup.insert_or_assign(new_game.session_id, to_update_game.first);
		} else {
			existing_game->second.game = *to_update_game.second;
		}
	}
}

std::unordered_map<uint32_t, struct incoming_announcement> Client::get_announcements(){
	std::unordered_map<uint32_t, struct incoming_announcement> ret;
	for (const auto &announcement : incoming_announcements){
		ret.insert_or_assign(announcement.first, announcement.second.announcement);
	}
	return ret;
}

static std::vector<uint8_t> to_c_announcement(const struct outgoing_announcement_internal &announcement){
	std::vector<uint8_t> ret(sizeof(struct yakumo_discovery_client_announcement) + sizeof(struct yakumo_discovery_client_announcement_game) * announcement.games.size());

	struct yakumo_discovery_client_announcement *c_announcement = (struct yakumo_discovery_client_announcement *)ret.data();

	c_announcement->adhocctl_port = announcement.adhocctl_port;
	c_announcement->relay_port = announcement.relay_port;
	c_announcement->num_games = announcement.games.size();

	int offset = 0;
	for (const auto &game : announcement.games){
		snprintf(c_announcement->games[offset].name, sizeof(c_announcement->games[offset].name), "%s", game.second.game.name.c_str());
		snprintf(c_announcement->games[offset].product, sizeof(c_announcement->games[offset].product), "%s", game.second.game.product.c_str());
		c_announcement->games[offset].num_players = game.second.game.num_players;
		c_announcement->games[offset].session_id = game.second.session_id;
		offset++;
	}

	return ret;
}

ClientPumpStatus Client::pump(){
	if (dead){
		return ClientPumpStatus::ERROR;
	}

	auto now = std::chrono::high_resolution_clock::now();

	while (true){
		struct yakumo_discovery_client_event event;
		yakumo_discovery_client_get_event(c_client, &event);
		switch(event.type){
			case YAKUMO_DISCOVERY_CLIENT_EVENT_ERROR:{
				LOG_TS("%s: event receive failed\n", __func__);
				dead = true;
				return ClientPumpStatus::ERROR;
			}
			case YAKUMO_DISCOVERY_CLIENT_EVENT_GAME:{
				if (broadcast_addresses.find(event.game.addr) != broadcast_addresses.end()){
					break;
				}

				struct incoming_announcement incoming_announcement;
				event.game.product[sizeof(event.game.product) - 1] = '\0';
				incoming_announcement.product = std::string(event.game.product);
				event.game.name[sizeof(event.game.name) - 1] = '\0';
				incoming_announcement.name = std::string(event.game.name);
				incoming_announcement.adhocctl_port = event.game.adhocctl_port;
				incoming_announcement.relay_port = event.game.relay_port;
				incoming_announcement.num_players = event.game.num_players;
				incoming_announcement.addr = get_address_string(event.game.addr);

				auto existing_announcement = incoming_announcements.find(event.game.session_id);
				if (existing_announcement == incoming_announcements.end()){
					struct incoming_announcement_internal new_announcement;
					new_announcement.last_seen = now;
					new_announcement.announcement = incoming_announcement;
					incoming_announcements.insert_or_assign(event.game.session_id, new_announcement);
				} else {
					existing_announcement->second.announcement = incoming_announcement;
					existing_announcement->second.last_seen = now;
				}

				auto existing_outgoing_announcement_product_id = outgoing_announcement_lookup.find(event.game.session_id);
				if (existing_outgoing_announcement_product_id != outgoing_announcement_lookup.end()){
					std::string key = existing_outgoing_announcement_product_id->second;

					auto existing_outgoing_announcement = outgoing_announcement.games.find(key);

					// escape hatch for a targetted DOS attack
					if (incoming_announcements.size() + outgoing_announcement.games.size() >= (uint64_t)GLOBAL_MAX_NUM_ANNOUNCEMENTS){
						incoming_announcements.clear();
					}

					uint32_t new_session_id = next_session_id();
					while(outgoing_announcement_lookup.find(new_session_id) != outgoing_announcement_lookup.end() ||
						incoming_announcements.find(new_session_id) != incoming_announcements.end()
					){
						new_session_id = next_session_id();
					}

					existing_outgoing_announcement->second.session_id = new_session_id;

					outgoing_announcement_lookup.erase(event.game.session_id);
					outgoing_announcement_lookup.insert_or_assign(new_session_id, key);
				}

				break;
			}
			case YAKUMO_DISCOVERY_CLIENT_EVENT_QUERY:{
				uint32_t return_address = yakumo_discovery_client_get_return_addr(event.query.addr);
				if (broadcast_addresses.find(return_address) == broadcast_addresses.end()){
					break;
				}

				std::vector<uint8_t> c_announcement = to_c_announcement(outgoing_announcement);
				bool send_status = yakumo_discovery_client_send_announcement(c_client, (struct yakumo_discovery_client_announcement *)c_announcement.data(), event.query.addr, event.query.port);

				if (!send_status){
					LOG_TS("%s: query respond failed\n", __func__);
					dead = true;
					return ClientPumpStatus::ERROR;
				}

				break;
			}
			case YAKUMO_DISCOVERY_CLIENT_EVENT_IDLE:{
				break;
			}
		}
		if (event.type == YAKUMO_DISCOVERY_CLIENT_EVENT_IDLE){
			break;
		}
	}

	auto time_since_last_broadcast = now - last_broadcast;
	uint64_t time_since_last_broadcast_ms = time_since_last_broadcast / std::chrono::milliseconds(1);
	if (time_since_last_broadcast_ms < config.yakumo_discovery_announcement_interval_ms){
		return ClientPumpStatus::SUCCESS;
	}

	last_broadcast = now;

	std::unordered_set<uint32_t> current_broadcast_addresses = get_broadcast_addresses(config.ip_addr);
	if (broadcast_addresses != current_broadcast_addresses){
		LOG_TS("%s: interface change detected\n", __func__);
		dead = true;
		return ClientPumpStatus::ERROR;
	}

	std::vector<uint8_t> c_announcement = to_c_announcement(outgoing_announcement);

	bool broadcast_status = yakumo_discovery_client_broadcast_announcement(c_client, (struct yakumo_discovery_client_announcement *)c_announcement.data());
	if (!broadcast_status){
		LOG_TS("%s: broadcasting failed\n", __func__);
		dead = true;
		return ClientPumpStatus::ERROR;
	}

	return ClientPumpStatus::SUCCESS;
}

void Client::set_config(const struct aemu_postoffice_server::config &config){
	auto old_config = this->config;
	this->config = config;

	this->config.ip_addr = old_config.ip_addr;
	this->config.yakumo_discovery_port = old_config.yakumo_discovery_port;
}

Client::~Client(){
	if (c_client != NULL){
		destroy_yakumo_discovery_client(c_client);
	}
}
}
