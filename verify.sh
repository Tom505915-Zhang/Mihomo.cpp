set -e
g++ -std=c++17 -pthread -DRIPPLE_TEST_CRYPTO -DRIPPLE_TEST_FD -include openssl/hmac.h -include openssl/rand.h Ripple.cpp -lcrypto -o tun-test
python3 ss_test.py ./tun-test
python3 tun_test.py
