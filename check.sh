set -eu
g++ -std=c++17 -Wall -Wextra -Wpedantic -pthread -O2 Ripple.cpp -o ripple
./ripple example.yaml --check
./ripple direct.yaml --check
python3 tests.py
python3 integration.py
python3 stress.py
bash verify.sh
python3 ws_test.py ./tun-test
python3 feed_test.py
