set -eu
export ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1
g++ -std=c++17 -pthread -fsanitize=address,undefined -g -O1 -fno-omit-frame-pointer -no-pie Ripple.cpp -o asan
python3 tests.py ./asan
python3 integration.py ./asan
