set -xe
g++ --std=c++20 -Wall banlist_test.cpp banlist.cpp log.cpp ../../server_cpp/log.cpp ../../server_cpp/native_socket_linux.cpp ../../server_cpp/file_util.cpp -o banlist_test.out
./banlist_test.out
