set -xe

bash config_test.sh
(
	cd ../adhocctl/server_cpp
	bash game_db_test.sh
	bash banlist_test.sh
	bash social_filter_test.sh
)

SRC="log native_socket_linux session server semaphore main enet enet_impl ../adhocctl/server_cpp/log common ../adhocctl/server_cpp/client ../adhocctl/server_cpp/server ../adhocctl/server_cpp/snapshot file_util ../adhocctl/server_cpp/game_db ../adhocctl/server_cpp/banlist ../adhocctl/server_cpp/social_filter config snapshot http_status_server"

DEBUG=${DEBUG:-false}

BUILD_FLAGS="-g -O2 -fPIC --std=c++20 -Wformat"
if $DEBUG
then
	BUILD_FLAGS="-g -O0 -fPIC --std=c++20 -fsanitize=leak -Wformat"
fi

LINK_FLAGS=""

CPPC=g++

built=""
for f in $SRC
do
	$CPPC $BUILD_FLAGS -c ${f}.cpp -o ${f}.o
	built="$built ${f}.o"
done

$CPPC $LINK_FLAGS $built -lpthread -o aemu_postoffice
