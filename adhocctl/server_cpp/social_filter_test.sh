set -xe
g++ --std=c++20 -Wall social_filter_test.cpp social_filter.cpp log.cpp ../../server_cpp/log.cpp ../../server_cpp/file_util.cpp ../../server_cpp/common.cpp -lpthread -o social_filter_test.out
./social_filter_test.out
