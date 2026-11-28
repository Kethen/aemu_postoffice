// SPDX-License-Identifier: GPL-3.0-only

#include "../../ext/json/json.hpp"

#include "social_filter.h"

using namespace aemu_postoffice_adhocctl_server;

bool write_file(const std::string &path, const std::string &data){
	FILE *out_file = fopen(path.c_str(), "w");

	if (out_file == NULL){
		printf("%s: failed opening %s for writing\n", __func__, path.c_str());
		exit(1);
		return false;
	}

	int write_result = fwrite(data.data(), data.size(), 1, out_file);

	fclose(out_file);
	if (write_result != 1){
		printf("%s: failed writing to %s\n", __func__, path.c_str());
		exit(1);
		return false;
	}

	return true;
}

int main(){
	// test loading
	nlohmann::json test_filter;
	write_file("test_social_filter.json", test_filter.dump());
	struct social_filter parsed_filter;

	bool parse_status = parse_social_filter_from_json("test_social_filter.json", parsed_filter);
	if (parse_status){
		printf("%s, %d: invalid file parsed successfully\n", __func__, __LINE__);
		exit(1);
	}

	test_filter["censor_strings"] = nlohmann::json::array();
	write_file("test_social_filter.json", test_filter.dump());

	parse_status = parse_social_filter_from_json("test_social_filter.json", parsed_filter);
	if (!parse_status){
		printf("%s, %d: valid file parsed failed\n", __func__, __LINE__);
		exit(1);
	}

	// test comparing
	test_filter["censor_strings"].push_back("abc");
	test_filter["censor_strings"].push_back("efg");
	write_file("test_social_filter.json", test_filter.dump());
	parse_status = parse_social_filter_from_json("test_social_filter.json", parsed_filter);
	if (!parse_status){
		printf("%s, %d: valid file parsed failed\n", __func__, __LINE__);
		exit(1);
	}

	struct social_filter parsed_filter_2 = parsed_filter;
	if (!social_filter_same(parsed_filter, parsed_filter_2)){
		printf("%s, %d: matching filter matched as different filters\n", __func__, __LINE__);
	}

	test_filter["censor_strings"] = nlohmann::json::array();
	test_filter["censor_strings"].push_back("def");
	test_filter["censor_strings"].push_back("hij");
	write_file("test_social_filter.json", test_filter.dump());
	parse_status = parse_social_filter_from_json("test_social_filter.json", parsed_filter);
	if (!parse_status){
		printf("%s, %d: valid file parsed failed\n", __func__, __LINE__);
		exit(1);
	}

	if (social_filter_same(parsed_filter, parsed_filter_2)){
		printf("%s, %d: different filter matched as same filter\n", __func__, __LINE__);
		exit(1);
	}

	test_filter["censor_strings"] = nlohmann::json::array();
	write_file("test_social_filter.json", test_filter.dump());
	parse_status = parse_social_filter_from_json("test_social_filter.json", parsed_filter);
	if (!parse_status){
		printf("%s, %d: valid file parsed failed\n", __func__, __LINE__);
		exit(1);
	}

	if (social_filter_same(parsed_filter, parsed_filter_2)){
		printf("%s, %d: different filter matched as same filter\n", __func__, __LINE__);
		exit(1);
	}

	// test filtering
	parsed_filter = parsed_filter_2;
	std::string censored_string = parsed_filter.censor_string("123 456 789 AbC eFg hello :)");

	if (censored_string != "123 456 789 *** *** hello :)"){
		printf("%s, %d: the filter did not work, resulted string %s\n", __func__, __LINE__, censored_string.c_str());
		exit(1);
	}

	censored_string = parsed_filter.censor_string("a b_**c");

	if (censored_string != "****"){
		printf("%s, %d: the filter did not work, resulted string %s\n", __func__, __LINE__, censored_string.c_str());
		exit(1);
	}

	censored_string = parsed_filter.censor_string("e__ f ** g");

	if (censored_string != "****"){
		printf("%s, %d: the filter did not work, resulted string %s\n", __func__, __LINE__, censored_string.c_str());
		exit(1);
	}

	printf("%s: test ok\n", __func__);

	return 0;
}
