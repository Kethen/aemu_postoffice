set -xe

C_SRC="yakumo_discovery_client yakumo_discovery_client_mem sock_impl_udp_windows ../client/log_impl_stdc"
CPP_SRC="test yakumo_discovery_client_cpp ../server_cpp/native_socket_windows ../server_cpp/log log"

CC=x86_64-w64-mingw32-gcc
CPPC=x86_64-w64-mingw32-g++

CFLAGS="-Wall -g -O0"
CPPFLAGS="-std=c++20"

OBJ=""

for src in $C_SRC
do
	$CC $CFLAGS -c ${src}.c -o ${src}.o
	OBJ="$OBJ ${src}.o"
done

for src in $CPP_SRC
do
	$CPPC $CFLAGS $CPPFLAGS -c ${src}.cpp -o ${src}.o
	OBJ="$OBJ ${src}.o"
done

$CPPC $CPPFLAGS $CFLAGS $OBJ -o yakumo_discovery_client_test.exe -static -liphlpapi -lws2_32
wine ./yakumo_discovery_client_test.exe
