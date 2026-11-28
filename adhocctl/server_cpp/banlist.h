// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <string>
#include <set>
#include <map>

#include <stdint.h>

namespace aemu_postoffice_adhocctl_server{

struct banlist_ip_addr_or_network{
	uint8_t data[16];
	uint8_t netmask;

	std::string to_string() const;
	bool from_string(const std::string &str);
	bool operator==(const struct banlist_ip_addr_or_network &rhs) const;
	bool matches(const struct banlist_ip_addr_or_network &ip_addr) const;
};

struct banlist_ruleset{
	std::map<std::string, struct banlist_ip_addr_or_network> networks;
	std::set<std::string> ips;
	bool is_banned(const struct banlist_ip_addr_or_network &ip_addr) const;
};

struct banlist {
	struct banlist_ruleset chat_mute;
	struct banlist_ruleset ban;
};

bool parse_banlist_from_json(std::string path, struct banlist &out);
bool banlist_same(const struct banlist &lhs, const struct banlist &rhs);

}
