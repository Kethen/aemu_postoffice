// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <string>
#include <set>

namespace aemu_postoffice_adhocctl_server{

struct social_filter{
	std::set<std::string> censor_strings;

	std::string censor_string(const std::string &orig);
};

bool parse_social_filter_from_json(std::string path, struct social_filter &out);
bool social_filter_same(const struct social_filter &lhs, const struct social_filter &rhs);

}
