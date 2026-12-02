// SPDX-License-Identifier: GPL-3.0-only

#include "../../ext/json/json.hpp"

#include <algorithm>

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "../../server_cpp/native_socket.h"
#include "../../server_cpp/file_util.h"
#include "../../server_cpp/common.h"
#include "log.h"
#include "banlist.h"

using namespace aemu_postoffice_server;

namespace aemu_postoffice_adhocctl_server{

std::string banlist_ip_addr_or_network::to_string() const{
	char buf[64] = {0};
	sprintf(buf, "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x/%d", (int)data[0], (int)data[1], (int)data[2], (int)data[3], (int)data[4], (int)data[5], (int)data[6], (int)data[7], (int)data[8], (int)data[9], (int)data[10], (int)data[11], (int)data[12], (int)data[13], (int)data[14], (int)data[15], (int)netmask);
	return std::string(buf);
}

bool banlist_ip_addr_or_network::from_string(const std::string &str){
	char addr_buf[64] = {0};
	char netmask_buf[64] = {0};
	const char *c_str = str.c_str();
	const char *first_slash = strstr(c_str, "/");
	if (first_slash == NULL){
		strncpy(addr_buf, c_str, sizeof(addr_buf) - 1);
	} else {
		int addr_len = (uint64_t)first_slash - (uint64_t)c_str;
		strncpy(addr_buf, c_str, std::min(addr_len, (int)sizeof(addr_buf) - 1));
		strncpy(netmask_buf, first_slash + 1, sizeof(netmask_buf) - 1);
	}

	AddrFamily ip_version = get_ip6_bytes(std::string(addr_buf), data);
	if (ip_version == AddrFamily::UNKNOWN){
		return false;
	}
	bool is_ipv6 = ip_version == AddrFamily::IPV6;
	netmask = atoi(netmask_buf);

	if (!is_ipv6 && netmask != 0){
		netmask = netmask + 12 * 8;
	}

	if (netmask == 128){
		// effectively a full address check
		netmask = 0;
	}
	if (netmask > 128){
		return false;
	}

	return true;
}

bool banlist_ip_addr_or_network::operator==(const struct banlist_ip_addr_or_network &rhs) const{
	if (netmask != rhs.netmask){
		return false;
	}
	if (memcmp(data, rhs.data, 16) != 0){
		return false;
	}
	return true;
}

bool banlist_ip_addr_or_network::matches(const struct banlist_ip_addr_or_network &ip_addr) const{
	if (netmask == 0){
		return *this == ip_addr;
	}

	int bytes_to_check = netmask / 8;
	int bits_to_check = netmask % 8;

	if (bytes_to_check != 0){
		if (memcmp(data, ip_addr.data, bytes_to_check) != 0){
			return false;
		}
	}

	if (bits_to_check != 0){
		uint8_t mask = 0xff << (8 - bits_to_check);
		if ((data[bytes_to_check] & mask) != (ip_addr.data[bytes_to_check] & mask)){
			return false;
		}
	}

	return true;
}

bool parse_banlist_from_json(std::string path, struct banlist &out){
	out.chat_mute.networks.clear();
	out.chat_mute.ips.clear();
	out.ban.networks.clear();
	out.ban.ips.clear();

	std::string raw_json = read_file_to_string(path);
	if (raw_json == ""){
		return false;
	}

	nlohmann::json parsed_json;
	try{
		parsed_json = nlohmann::json::parse(raw_json);
	}catch(...){
		LOG("%s: failed parsing %s\n", __func__, path.c_str());
		return false;
	}

	auto chat_mute = parsed_json.find("chat_mute");
	if (chat_mute == parsed_json.end()){
		LOG("%s: chat_mute list missing\n", __func__);
		return false;
	}
	if (!chat_mute.value().is_array()){
		LOG("%s: chat_mute list is not an array\n", __func__);
		return false;
	}

	auto ban = parsed_json.find("ban");
	if (ban == parsed_json.end()){
		LOG("%s: ban list missing\n", __func__);
		return false;
	}
	if (!ban.value().is_array()){
		LOG("%s: ban list is not an array\n", __func__);
		return false;
	}

	#define FILL_RULESET(name) { \
		for (auto item = name.value().begin(); item != name.value().end();item++){ \
			if (!item.value().is_string()){ \
				LOG("%s: non string value in %s list\n", __func__, STR(name)); \
				out.name.ips.clear(); \
				out.name.networks.clear(); \
				return false; \
			} \
			std::string item_str = item.value(); \
			struct banlist_ip_addr_or_network ip_addr_or_network; \
			bool parse_status = ip_addr_or_network.from_string(item_str); \
			if (!parse_status){ \
				LOG("%s: bad %s list item %s\n", __func__, STR(name), item_str.c_str()); \
				out.name.ips.clear(); \
				out.name.networks.clear(); \
				return false; \
			} \
			if (ip_addr_or_network.netmask == 0){ \
				out.name.ips.insert(ip_addr_or_network.to_string()); \
			} else { \
				out.name.networks.insert_or_assign(ip_addr_or_network.to_string(), ip_addr_or_network); \
			} \
		} \
	}

	FILL_RULESET(chat_mute);
	FILL_RULESET(ban);

	#undef FILL_RULESET

	return true;
}

bool banlist_same(const struct banlist &lhs, const struct banlist &rhs){
	if (lhs.chat_mute.networks.size() != rhs.chat_mute.networks.size() ||
		lhs.chat_mute.ips.size() != rhs.chat_mute.ips.size() ||
		lhs.ban.networks.size() != rhs.ban.networks.size() ||
		lhs.ban.ips.size() != rhs.ban.ips.size()
	){
		return false;
	}

	#define COMPARE_RULESET(name) { \
		auto lhs_network_itr = lhs.name.networks.begin(); \
		auto rhs_network_itr = rhs.name.networks.begin(); \
		while(true){ \
			if (lhs_network_itr == lhs.name.networks.end()){ \
				break; \
			} \
			if (lhs_network_itr->second != rhs_network_itr->second){ \
				return false; \
			} \
			lhs_network_itr++; \
			rhs_network_itr++; \
		} \
		auto lhs_ip_itr = lhs.name.ips.begin(); \
		auto rhs_ip_itr = rhs.name.ips.begin(); \
		while(true){ \
			if (lhs_ip_itr == lhs.name.ips.end()){ \
				break; \
			} \
			if (*lhs_ip_itr != *rhs_ip_itr){ \
				return false; \
			} \
			lhs_ip_itr++; \
			rhs_ip_itr++; \
		} \
	}

	COMPARE_RULESET(chat_mute);
	COMPARE_RULESET(ban);

	#undef COMPARE_RULESET

	return true;
}

bool banlist_ruleset::is_banned(const struct banlist_ip_addr_or_network &ip_addr) const{
	for (auto const &network : networks){
		if (network.second.matches(ip_addr)){
			return true;
		}
	}
	if (ips.find(ip_addr.to_string()) != ips.end()){
		return true;
	}
	return false;
}

}
