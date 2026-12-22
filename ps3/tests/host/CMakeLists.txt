cmake_minimum_required(VERSION 3.20)
project(vitals_ps3_ssl_tests C)

# vitals' libssl built for this machine, with the host's platform (this folder's *_posix.c in place
# of vitals-ssl/src/platform/'s console ones; gmtime.c is the console's own), and the same Mbed TLS,
# called as Sony's libhttp calls it, against server.py (run_tests.py):
#   cmake -S tests/host -B build/tests-host && cmake --build build/tests-host && ctest --test-dir build/tests-host
set(SSL ${CMAKE_CURRENT_SOURCE_DIR}/../../vitals-ssl)
# What both consoles share (the repository's shared/)
set(SHARED ${CMAKE_CURRENT_SOURCE_DIR}/../../../shared)
include(${CMAKE_CURRENT_SOURCE_DIR}/../../dependencies.cmake)
vitals_download("${VITALS_MBEDTLS_URL}" "${VITALS_MBEDTLS_SHA256}" VITALS_MBEDTLS_ARCHIVE)
add_subdirectory(${SSL}/crypto crypto)

find_package(Threads REQUIRED)
find_package(Python3 COMPONENTS Interpreter REQUIRED)
enable_testing()

add_executable(vitals_ssl_tests
	${SSL}/src/core.c
	${SSL}/src/ca_store.c
	${SSL}/src/ca_saved.c
	${SSL}/../../shared/src/ca_scan.c
	${SSL}/../../shared/src/signature_memo.c
	${SSL}/../../shared/src/session_cache.c
	${SSL}/src/sha1.c
	${SSL}/src/certificate.c
	${SSL}/src/connection.c
	${SSL}/src/public.c
	${SSL}/src/platform/gmtime.c
	platform_posix.c
	pool_posix.c
	crypto_platform_posix.c
	test_main.c)
# include/ first: its vitals_log.h in place of the console's
target_include_directories(vitals_ssl_tests BEFORE PRIVATE include)
target_include_directories(vitals_ssl_tests PRIVATE ${SSL}/src ${SSL}/src/platform ${SSL}/../common ${SSL}/../../shared/include)
# With the debug log compiled in, so its lines run too
target_compile_definitions(vitals_ssl_tests PRIVATE VITALS_DEBUG=2)
target_compile_options(vitals_ssl_tests PRIVATE -std=gnu11 -g -Wall -Wextra -Werror
	-fsanitize=address,undefined -fno-omit-frame-pointer)
target_link_options(vitals_ssl_tests PRIVATE -fsanitize=address,undefined)
target_link_libraries(vitals_ssl_tests PRIVATE mbedtls mbedx509 tfpsacrypto Threads::Threads)

add_test(NAME vitals_ssl
	COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/run_tests.py $<TARGET_FILE:vitals_ssl_tests>)
set_tests_properties(vitals_ssl PROPERTIES TIMEOUT 180)

# The libhttp probe (tests/http-probe) on this machine, against vitals' libhttp and libssl built
# for it with AddressSanitizer (tests/host/http): its lines diffed against Sony's, as an RPCS3 run's
# are (tools/http_probe.sh host). The probe and libhttp include PS3DK's cell/http and cell/ssl
# headers: `make test` copies them out of the SDK image into build/ps3dk-include (MIT, PS3DK's
# LICENSE), and without them this test isn't built
set(VITALS_PS3DK_INCLUDE ${CMAKE_CURRENT_SOURCE_DIR}/../../build/ps3dk-include CACHE PATH "PS3DK's cell/http and cell/ssl headers")
if(EXISTS ${VITALS_PS3DK_INCLUDE}/cell/http.h)
	set(HTTP ${CMAKE_CURRENT_SOURCE_DIR}/../../vitals-http)
	set(PROBE ${CMAKE_CURRENT_SOURCE_DIR}/../http-probe)
	add_executable(vitals_http_probe
		${HTTP}/src/core.c
		${HTTP}/src/client.c
		${HTTP}/src/headers.c
		${HTTP}/src/transaction.c
		${HTTP}/src/tls.c
		${HTTP}/src/proxy.c
		${HTTP}/src/cookie.c
		${HTTP}/src/auth.c
		${HTTP}/src/cache.c
		${HTTP}/src/inflate.c
		${HTTP}/src/unnamed.c
		${HTTP}/src/util.c
		${HTTP}/src/redirect.c
		${SHARED}/src/host_map.c
		${SHARED}/src/useragent_line.c
		${SHARED}/src/redirect_list.c
		${SHARED}/src/redirect_rules.c
		${SHARED}/src/http_date.c
		${SHARED}/src/md5.c
		${SHARED}/src/idle_list.c
		${PROBE}/source/main.c
		${PROBE}/source/util.c
		${PROBE}/source/cookie.c
		${PROBE}/source/transaction.c
		${PROBE}/source/auth.c
		${PROBE}/source/proxy.c
		${PROBE}/source/unnamed.c
		${PROBE}/source/additions.c
		${PROBE}/source/pool.c
		http/platform_http_posix.c
		http/probe_host.c
		${SSL}/src/core.c
		${SSL}/src/ca_store.c
		${SSL}/src/ca_saved.c
		${SSL}/../../shared/src/ca_scan.c
		${SSL}/../../shared/src/signature_memo.c
		${SSL}/../../shared/src/session_cache.c
		${SSL}/src/sha1.c
		${SSL}/src/certificate.c
		${SSL}/src/connection.c
		${SSL}/src/public.c
		${SSL}/src/platform/gmtime.c
		platform_posix.c
		pool_posix.c
		crypto_platform_posix.c)
	set_source_files_properties(${PROBE}/source/main.c PROPERTIES COMPILE_DEFINITIONS main=vitals_probe_main)
	# The probe's sources: http/include's stand-ins, then PS3DK's headers
	set_source_files_properties(
		${PROBE}/source/main.c ${PROBE}/source/util.c ${PROBE}/source/cookie.c ${PROBE}/source/transaction.c
		${PROBE}/source/auth.c ${PROBE}/source/proxy.c ${PROBE}/source/unnamed.c ${PROBE}/source/additions.c ${PROBE}/source/pool.c
		http/probe_host.c
		PROPERTIES INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/http/include;${VITALS_PS3DK_INCLUDE}"
		COMPILE_OPTIONS "-Wno-error")
	set_source_files_properties(
		${HTTP}/src/core.c ${HTTP}/src/client.c ${HTTP}/src/headers.c ${HTTP}/src/transaction.c ${HTTP}/src/tls.c
		${HTTP}/src/proxy.c ${HTTP}/src/cookie.c ${HTTP}/src/auth.c ${HTTP}/src/cache.c
		${HTTP}/src/inflate.c ${HTTP}/src/unnamed.c ${HTTP}/src/util.c ${HTTP}/src/redirect.c
		${SHARED}/src/host_map.c ${SHARED}/src/redirect_list.c ${SHARED}/src/redirect_rules.c ${SHARED}/src/http_date.c ${SHARED}/src/md5.c ${SHARED}/src/idle_list.c ${SHARED}/src/useragent_line.c
		http/platform_http_posix.c
		PROPERTIES INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/include;${HTTP}/src;${HTTP}/../common;${SHARED}/include;${CMAKE_CURRENT_SOURCE_DIR}/http/include;${VITALS_PS3DK_INCLUDE}")
	set_source_files_properties(
		${SSL}/src/core.c ${SSL}/src/ca_store.c ${SSL}/src/ca_saved.c ${SSL}/../../shared/src/ca_scan.c ${SSL}/src/sha1.c ${SSL}/src/certificate.c ${SSL}/src/connection.c
		${SSL}/../../shared/src/signature_memo.c
		${SSL}/../../shared/src/session_cache.c
		${SSL}/src/public.c ${SSL}/src/platform/gmtime.c platform_posix.c pool_posix.c crypto_platform_posix.c
		PROPERTIES INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/include;${SSL}/src;${SSL}/src/platform;${SSL}/../common;${SSL}/../../shared/include")
	target_compile_definitions(vitals_http_probe PRIVATE VITALS_DEBUG=2)
	target_compile_options(vitals_http_probe PRIVATE -std=gnu11 -g -Wall -Wextra -Werror
		-fsanitize=address,undefined -fno-omit-frame-pointer)
	target_link_options(vitals_http_probe PRIVATE -fsanitize=address,undefined)
	target_link_libraries(vitals_http_probe PRIVATE mbedtls mbedx509 tfpsacrypto Threads::Threads)
	add_test(NAME vitals_http_probe
		COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/../../tools/http_probe.sh host $<TARGET_FILE:vitals_http_probe>)
	set_tests_properties(vitals_http_probe PROPERTIES TIMEOUT 300)

	# libhttp and libssl on this machine, for the tests that call them as a game does
	set(VITALS_HOST_LIBHTTP
		${HTTP}/src/core.c
		${HTTP}/src/client.c
		${HTTP}/src/headers.c
		${HTTP}/src/transaction.c
		${HTTP}/src/tls.c
		${HTTP}/src/proxy.c
		${HTTP}/src/cookie.c
		${HTTP}/src/auth.c
		${HTTP}/src/cache.c
		${HTTP}/src/inflate.c
		${HTTP}/src/unnamed.c
		${HTTP}/src/util.c
		${HTTP}/src/redirect.c
		${SHARED}/src/host_map.c
		${SHARED}/src/useragent_line.c
		${SHARED}/src/redirect_list.c
		${SHARED}/src/redirect_rules.c
		${SHARED}/src/http_date.c
		${SHARED}/src/md5.c
		${SHARED}/src/idle_list.c
		http/platform_http_posix.c
		http/probe_host.c
		${SSL}/src/core.c
		${SSL}/src/ca_store.c
		${SSL}/src/ca_saved.c
		${SSL}/../../shared/src/ca_scan.c
		${SSL}/../../shared/src/signature_memo.c
		${SSL}/../../shared/src/session_cache.c
		${SSL}/src/sha1.c
		${SSL}/src/certificate.c
		${SSL}/src/connection.c
		${SSL}/src/public.c
		${SSL}/src/platform/gmtime.c
		platform_posix.c
		pool_posix.c
		crypto_platform_posix.c)

	# Upgrades to https in the redirect list (http/test_upgrade.c) on the same libhttp and libssl,
	# against the Vita's libhttp test server, which serves HTTP and HTTPS (run_upgrade_test.py)
	add_executable(vitals_http_upgrade_tests ${VITALS_HOST_LIBHTTP} http/test_upgrade.c)
	set_source_files_properties(http/test_upgrade.c
		PROPERTIES INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/http/include;${VITALS_PS3DK_INCLUDE}")
	target_compile_definitions(vitals_http_upgrade_tests PRIVATE VITALS_DEBUG=2)
	target_compile_options(vitals_http_upgrade_tests PRIVATE -std=gnu11 -g -Wall -Wextra -Werror
		-fsanitize=address,undefined -fno-omit-frame-pointer)
	target_link_options(vitals_http_upgrade_tests PRIVATE -fsanitize=address,undefined)
	target_link_libraries(vitals_http_upgrade_tests PRIVATE mbedtls mbedx509 tfpsacrypto Threads::Threads)
	add_test(NAME vitals_http_upgrade
		COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/http/run_upgrade_test.py $<TARGET_FILE:vitals_http_upgrade_tests>)
	set_tests_properties(vitals_http_upgrade PROPERTIES TIMEOUT 180)

	# A transaction cancelled from another thread while its request runs (http/test_abort.c), with
	# a server of its own on this machine
	add_executable(vitals_http_abort_tests ${VITALS_HOST_LIBHTTP} http/test_abort.c)
	set_source_files_properties(http/test_abort.c
		PROPERTIES INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/http/include;${VITALS_PS3DK_INCLUDE}")
	target_compile_definitions(vitals_http_abort_tests PRIVATE VITALS_DEBUG=2)
	target_compile_options(vitals_http_abort_tests PRIVATE -std=gnu11 -g -Wall -Wextra -Werror
		-fsanitize=address,undefined -fno-omit-frame-pointer)
	target_link_options(vitals_http_abort_tests PRIVATE -fsanitize=address,undefined)
	target_link_libraries(vitals_http_abort_tests PRIVATE mbedtls mbedx509 tfpsacrypto Threads::Threads)
	add_test(NAME vitals_http_abort COMMAND $<TARGET_FILE:vitals_http_abort_tests>)
	set_tests_properties(vitals_http_abort PROPERTIES TIMEOUT 60 ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0")

	# A request sent again (http/test_resend.c): on a kept connection the server had closed, and
	# after a 401, its body included, with a server of its own on this machine
	add_executable(vitals_http_resend_tests ${VITALS_HOST_LIBHTTP} http/test_resend.c)
	set_source_files_properties(http/test_resend.c
		PROPERTIES INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/http/include;${VITALS_PS3DK_INCLUDE}")
	target_compile_definitions(vitals_http_resend_tests PRIVATE VITALS_DEBUG=2)
	target_compile_options(vitals_http_resend_tests PRIVATE -std=gnu11 -g -Wall -Wextra -Werror
		-fsanitize=address,undefined -fno-omit-frame-pointer)
	target_link_options(vitals_http_resend_tests PRIVATE -fsanitize=address,undefined)
	target_link_libraries(vitals_http_resend_tests PRIVATE mbedtls mbedx509 tfpsacrypto Threads::Threads)
	add_test(NAME vitals_http_resend COMMAND $<TARGET_FILE:vitals_http_resend_tests>)
	set_tests_properties(vitals_http_resend PROPERTIES TIMEOUT 60 ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0")

	# Many HTTPS requests at once (http/test_burst.c) on the same libhttp and libssl, each handshake
	# through Mozilla's bundle, with ThreadSanitizer in place of AddressSanitizer: a race between
	# the threads fails the test even when the run happens to pass (run_burst_test.py). Only with a
	# compiler that has ThreadSanitizer's runtime
	include(CheckCSourceCompiles)
	set(CMAKE_REQUIRED_FLAGS -fsanitize=thread)
	set(CMAKE_REQUIRED_LINK_OPTIONS -fsanitize=thread)
	check_c_source_compiles("int main(void) { return 0; }" VITALS_HAVE_TSAN)
	unset(CMAKE_REQUIRED_FLAGS)
	unset(CMAKE_REQUIRED_LINK_OPTIONS)
endif()
if(EXISTS ${VITALS_PS3DK_INCLUDE}/cell/http.h AND VITALS_HAVE_TSAN)
	add_executable(vitals_http_burst_tests ${VITALS_HOST_LIBHTTP} http/test_burst.c http/key_slot_size.c)
	set_source_files_properties(http/test_burst.c
		PROPERTIES INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/http/include;${VITALS_PS3DK_INCLUDE}")
	# PSA's key slot, from TF-PSA-Crypto's private headers (http/key_slot_size.c)
	set_source_files_properties(http/key_slot_size.c
		PROPERTIES INCLUDE_DIRECTORIES "$<TARGET_PROPERTY:tfpsacrypto,INCLUDE_DIRECTORIES>")
	target_compile_definitions(vitals_http_burst_tests PRIVATE VITALS_DEBUG=2)
	target_compile_options(vitals_http_burst_tests PRIVATE -std=gnu11 -g -O1 -Wall -Wextra -Werror
		-fsanitize=thread -fno-omit-frame-pointer)
	target_link_options(vitals_http_burst_tests PRIVATE -fsanitize=thread)
	target_link_libraries(vitals_http_burst_tests PRIVATE mbedtls mbedx509 tfpsacrypto Threads::Threads)
	add_test(NAME vitals_http_burst
		COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/http/run_burst_test.py $<TARGET_FILE:vitals_http_burst_tests>)
	# 77: ThreadSanitizer couldn't start on this machine (run_burst_test.py says why)
	set_tests_properties(vitals_http_burst PROPERTIES TIMEOUT 300 SKIP_RETURN_CODE 77)
elseif(EXISTS ${VITALS_PS3DK_INCLUDE}/cell/http.h)
	message(STATUS "No ThreadSanitizer in this compiler: the burst test isn't built")
else()
	message(STATUS "No PS3DK headers in ${VITALS_PS3DK_INCLUDE}: the libhttp probe's host run isn't built")
endif()

# The DNS rules (../../../shared/dns/dns_rules.c, the PSP's too, on the shared dns_message.c and
# redirect list parser): what the kernel plugin applies to every process's DNS, run here first
set(COMMON ${CMAKE_CURRENT_SOURCE_DIR}/../../common)
add_executable(vitals_dns_rules_tests
	${SHARED}/dns/tests/test_dns_rules.c
	${SHARED}/dns/dns_rules.c
	${SHARED}/dns/dns_message.c
	${SHARED}/src/host_map.c
	${SHARED}/src/redirect_list.c)
target_include_directories(vitals_dns_rules_tests PRIVATE ${SHARED}/dns ${SHARED}/include ${COMMON})
target_compile_options(vitals_dns_rules_tests PRIVATE -std=gnu11 -g -Wall -Wextra -Werror -UNDEBUG
	-fsanitize=address,undefined -fno-omit-frame-pointer)
target_link_options(vitals_dns_rules_tests PRIVATE -fsanitize=address,undefined)
add_test(NAME vitals_dns_rules COMMAND vitals_dns_rules_tests)

# The redirect list as each console's libhttp keeps it (../../../shared/src/redirect_rules.c), with
# the sanitizers
add_executable(vitals_redirect_rules_tests ${SHARED}/tests/test_redirect_rules.c ${SHARED}/src/redirect_rules.c
	${SHARED}/src/redirect_list.c ${SHARED}/src/host_map.c)
target_include_directories(vitals_redirect_rules_tests PRIVATE ${SHARED}/include)
target_compile_options(vitals_redirect_rules_tests PRIVATE -std=gnu11 -g -Wall -Wextra -Werror -UNDEBUG
	-fsanitize=address,undefined -fno-omit-frame-pointer)
target_link_options(vitals_redirect_rules_tests PRIVATE -fsanitize=address,undefined)
add_test(NAME vitals_redirect_rules COMMAND vitals_redirect_rules_tests)
# The Vita's and PSP's cookie store, and every console's cookie dates, with the sanitizers
add_executable(vitals_cookie_jar_tests ${SHARED}/tests/test_cookie_jar.c ${SHARED}/src/cookie_jar.c ${SHARED}/src/http_date.c)
target_include_directories(vitals_cookie_jar_tests PRIVATE ${SHARED}/include)
target_compile_options(vitals_cookie_jar_tests PRIVATE -std=gnu11 -g -Wall -Wextra -Werror -UNDEBUG
	-fsanitize=address,undefined -fno-omit-frame-pointer)
target_link_options(vitals_cookie_jar_tests PRIVATE -fsanitize=address,undefined)
add_test(NAME vitals_cookie_jar COMMAND vitals_cookie_jar_tests)
# The Vita's and PS3's MD5, with the sanitizers
add_executable(vitals_md5_tests ${SHARED}/tests/test_md5.c ${SHARED}/src/md5.c)
target_include_directories(vitals_md5_tests PRIVATE ${SHARED}/include)
target_compile_options(vitals_md5_tests PRIVATE -std=gnu11 -g -Wall -Wextra -Werror -UNDEBUG
	-fsanitize=address,undefined -fno-omit-frame-pointer)
target_link_options(vitals_md5_tests PRIVATE -fsanitize=address,undefined)
add_test(NAME vitals_md5 COMMAND vitals_md5_tests)

# The CA store's scanner both consoles' libssl index with (../../../shared/src/ca_scan.c), with the
# sanitizers
add_executable(vitals_ca_scan_tests ${SHARED}/tests/test_ca_scan.c ${SHARED}/src/ca_scan.c)
target_include_directories(vitals_ca_scan_tests PRIVATE ${SHARED}/include)
target_compile_options(vitals_ca_scan_tests PRIVATE -std=gnu11 -g -Wall -Wextra -Werror -UNDEBUG
	-fsanitize=address,undefined -fno-omit-frame-pointer)
target_link_options(vitals_ca_scan_tests PRIVATE -fsanitize=address,undefined)
add_test(NAME vitals_ca_scan COMMAND vitals_ca_scan_tests)

# The CA store's prefix reader both consoles' libssl index with (../../../shared/include/vitals/
# ca_prefix.h), against Mbed TLS's full parse of Mozilla's roots and the Vita's list of Sony's
# (with the host's platform for Mbed TLS, as vitals_ssl_tests has)
add_executable(vitals_ca_prefix_tests ${SHARED}/tests/test_ca_prefix.c ${SHARED}/src/ca_scan.c
	${SSL}/src/platform/gmtime.c pool_posix.c crypto_platform_posix.c)
target_include_directories(vitals_ca_prefix_tests BEFORE PRIVATE include)
target_include_directories(vitals_ca_prefix_tests PRIVATE ${SSL}/src ${SSL}/src/platform ${SSL}/../common ${SHARED}/include)
target_compile_options(vitals_ca_prefix_tests PRIVATE -std=gnu11 -g -Wall -Wextra -Werror -UNDEBUG
	-fsanitize=address,undefined -fno-omit-frame-pointer)
target_link_options(vitals_ca_prefix_tests PRIVATE -fsanitize=address,undefined)
target_link_libraries(vitals_ca_prefix_tests PRIVATE mbedx509 tfpsacrypto Threads::Threads)
add_test(NAME vitals_ca_prefix COMMAND vitals_ca_prefix_tests ${SHARED}/assets/mozilla-certs.pem
	${SHARED}/../psv/vitals-app/assets/sony-certs.pem)
