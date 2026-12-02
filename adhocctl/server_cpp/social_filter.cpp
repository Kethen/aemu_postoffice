// SPDX-License-Identifier: GPL-3.0-only

#include <ctype.h>
#include <string.h>

#include "../../ext/json/json.hpp"

#include "../../server_cpp/file_util.h"
#include "../../server_cpp/common.h"
#include "log.h"
#include "social_filter.h"

using namespace aemu_postoffice_server;

namespace aemu_postoffice_adhocctl_server{

bool parse_social_filter_from_json(std::string path, struct social_filter &out){
	out.censor_strings.clear();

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

	auto censor_strings = parsed_json.find("censor_strings");
	if (censor_strings == parsed_json.end()){
		LOG("%s: missing censor_strings\n", __func__);
		return false;
	}
	if (!censor_strings.value().is_array()){
		LOG("%s: censor_strings is not an array\n");
		return false;
	}

	for (auto const &censor_string : censor_strings.value()){
		if (!censor_string.is_string()){
			LOG("%s: censor_strings contains non string element\n", __func__);
			out.censor_strings.clear();
			return false;
		}
		out.censor_strings.insert(censor_string);
	}

	return true;
}

bool social_filter_same(const struct social_filter &lhs, const struct social_filter &rhs){
	if (lhs.censor_strings.size() != rhs.censor_strings.size()){
		return false;
	}

	auto lhs_censor_strings_itr = lhs.censor_strings.begin();
	auto rhs_censor_strings_itr = rhs.censor_strings.begin();
	while(true){
		if (lhs_censor_strings_itr == lhs.censor_strings.end()){
			break;
		}
		if (*lhs_censor_strings_itr != *rhs_censor_strings_itr){
			return false;
		}
		lhs_censor_strings_itr++;
		rhs_censor_strings_itr++;
	}

	return true;
}

std::string social_filter::censor_string(const std::string &in){
	std::string ret = in;

	for (const auto &censor_string : censor_strings){
		int censor_string_size = censor_string.size();
		Buffer censor_string_lowered_buf(censor_string_size + 1);
		const char *censor_string_bytes = censor_string.c_str();
		char *censor_string_lowered = censor_string_lowered_buf.get_buf();
		censor_string_lowered[censor_string_size] = '\0';
		for (int i = 0;i < censor_string_size;i++){
			censor_string_lowered[i] = tolower(censor_string_bytes[i]);
		}

		while(true){
			Buffer ret_lowered_buf(ret.size() + 1);
			const char *ret_bytes = ret.c_str();
			char *ret_lowered = ret_lowered_buf.get_buf();
			ret_lowered[ret.size()] = '\0';

			for (int i = 0;i < (int)ret.size();i++){
				ret_lowered[i] = tolower(ret_bytes[i]);
			}

			const char *occurance = strstr(ret_lowered, censor_string_lowered);
			if (occurance == NULL){
				break;
			}

			int offset = (uint64_t)occurance - (uint64_t)ret_lowered;
			ret.replace(offset, censor_string_size, censor_string_size, '*');
		}

		Buffer ret_processing_buf(ret.size() + 1);
		char *ret_processing = ret_processing_buf.get_buf();
		memset(ret_processing, 0, ret.size() + 1);
		const char *ret_bytes = ret.c_str();
		int offset = 0;
		for (int i = 0;i < (int)ret.size();i++){
			char c = tolower(ret_bytes[i]);
			if (c >= 'a' && c <= 'z'){
				ret_processing[offset] = c;
				offset++;
			}
		}
		if (strstr(ret_processing, censor_string_lowered) != NULL){
			ret = "****";
			break;
		}
	}

	return ret;
}

}
