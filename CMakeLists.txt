cmake_minimum_required(VERSION 3.10)

# PrimeChain Next. Everything is under next/; the only outside code is in third_party/: mldsa-native
# (ML-DSA-65) and LMDB (the state store); plus OpenSSL (SHA3, Ed448, randomness) and GMP (integers).
project(primechain_next
    VERSION 0.1.0
    LANGUAGES C CXX
)

add_definitions(-D_FILE_OFFSET_BITS=64)

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/mldsa-native/mldsa/mldsa_native.c")
    message(FATAL_ERROR "missing mldsa-native submodule; run git submodule update --init")
endif()

add_library(primechain_mldsa65 STATIC
    third_party/mldsa-native/mldsa/mldsa_native.c
)
target_compile_definitions(primechain_mldsa65 PRIVATE MLD_CONFIG_PARAMETER_SET=65)
target_include_directories(primechain_mldsa65 PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/mldsa-native/mldsa
)

# The state store's database (docs/state-store-design.md): a pinned copy of LMDB (OpenLDAP Public License 2.8).
add_library(primechain_lmdb STATIC third_party/lmdb/mdb.c third_party/lmdb/midl.c)
set_target_properties(primechain_lmdb PROPERTIES C_STANDARD 99 POSITION_INDEPENDENT_CODE ON)
target_include_directories(primechain_lmdb PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/third_party/lmdb)
find_package(Threads REQUIRED)
target_link_libraries(primechain_lmdb PUBLIC Threads::Threads)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

enable_testing()
find_path(PRIMECHAIN_GMPXX_INCLUDE gmpxx.h)
find_library(PRIMECHAIN_GMP_LIBRARY gmp)
find_library(PRIMECHAIN_GMPXX_LIBRARY gmpxx)
if(NOT (PRIMECHAIN_GMPXX_INCLUDE AND PRIMECHAIN_GMP_LIBRARY AND PRIMECHAIN_GMPXX_LIBRARY))
    message(FATAL_ERROR "PrimeChain Next needs GMP (libgmp-dev)")
endif()
# A3.2 rule 3: one shared library for formats, checks and signatures (validator, miner, wallet),
# and the validator's own code (engine, store, consensus state machine) on top of it.
add_library(primechain_next_shared
    next/src/crypto.cpp
    next/src/numbers.cpp
    next/src/codec.cpp
    next/src/merkle.cpp
    next/src/model.cpp
    next/src/parameters.cpp
    next/src/rings.cpp
    next/src/rings_cubic.cpp
    next/src/consensus_messages.cpp
    next/src/wire.cpp
    next/src/query.cpp
    next/src/bank_protocol.cpp
    next/src/keyfile.cpp
    next/src/keys.cpp
    next/src/checkpoint.cpp
    next/src/notes.cpp
    next/src/banks.cpp
    next/src/mining.cpp
    next/src/pratt.cpp
    next/src/ec.cpp
    next/src/curvework.cpp
    next/src/cash.cpp
    next/src/payment_plan.cpp
)
# T1b: hybrid keys call ML-DSA-65 key generation from a seed directly.
set_source_files_properties(next/src/keys.cpp next/src/crypto.cpp PROPERTIES COMPILE_DEFINITIONS MLD_CONFIG_PARAMETER_SET=65)
set_target_properties(primechain_next_shared PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_include_directories(primechain_next_shared PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/next/include ${PRIMECHAIN_GMPXX_INCLUDE})
target_link_libraries(primechain_next_shared PUBLIC primechain_stark primechain_mldsa65 OpenSSL::Crypto ${PRIMECHAIN_GMPXX_LIBRARY} ${PRIMECHAIN_GMP_LIBRARY} Threads::Threads)
target_compile_options(primechain_next_shared PRIVATE -Wall -Wextra -Wpedantic)
add_library(primechain_next
    next/src/assets.cpp
    next/src/engine.cpp
    next/src/engine_rings.cpp
    next/src/engine_puzzles.cpp
    next/src/engine_queue.cpp
    next/src/engine_cash.cpp
    next/src/engine_notes.cpp
    next/src/engine_banks.cpp
    next/src/engine_mining.cpp
    next/src/registry.cpp
    next/src/store.cpp
    next/src/consensus.cpp
    next/src/durable_file.cpp
    next/src/state_store.cpp
)
set_target_properties(primechain_next PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain_next PUBLIC primechain_next_shared primechain_lmdb primechain_stark_both)
target_compile_options(primechain_next PRIVATE -Wall -Wextra -Wpedantic)
# A3.2 N1: the wire format. The test links the shared library only, which shows that it stands
# without the validator's code.
add_executable(primechain-next-wire-tests next/tests/wire_tests.cpp)
set_target_properties(primechain-next-wire-tests PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-next-wire-tests PRIVATE primechain_next_shared)
target_compile_options(primechain-next-wire-tests PRIVATE -Wall -Wextra -Wpedantic)
add_executable(primechain-next-payment-plan-tests next/tests/payment_plan_tests.cpp)
set_target_properties(primechain-next-payment-plan-tests PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-next-payment-plan-tests PRIVATE primechain_next_shared)
target_compile_options(primechain-next-payment-plan-tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME next_payment_plan COMMAND primechain-next-payment-plan-tests)
add_test(NAME next_wire COMMAND primechain-next-wire-tests unit)
add_test(NAME next_wire_refusals COMMAND primechain-next-wire-tests refusals)
add_test(NAME next_wire_bank COMMAND primechain-next-wire-tests bank)
add_test(NAME next_bank_desk COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/next/bank-desk/test_pcdesk.py)
add_test(NAME next_wire_alloc COMMAND primechain-next-wire-tests alloc)
add_test(NAME next_wire_fuzz COMMAND primechain-next-wire-tests fuzz 240)
set_tests_properties(next_wire next_wire_refusals next_wire_alloc PROPERTIES TIMEOUT 600)
set_tests_properties(next_wire_fuzz PROPERTIES TIMEOUT 900)
# Coverage-guided fuzzing of the decoders (docs/fuzzing.md): clang only, built on its own, e.g.
#   CC=clang CXX=clang++ cmake -S . -B build-fuzz -DPRIMECHAIN_FUZZ=ON
option(PRIMECHAIN_FUZZ "build the libFuzzer decoder target (clang)" OFF)
if(PRIMECHAIN_FUZZ)
    add_executable(primechain-next-decode-fuzz next/tests/decode_fuzz.cpp)
    set_target_properties(primechain-next-decode-fuzz PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
    target_link_libraries(primechain-next-decode-fuzz PRIVATE primechain_next_shared)
    target_compile_options(primechain-next-decode-fuzz PRIVATE -Wall -Wextra -fsanitize=fuzzer)
    target_link_options(primechain-next-decode-fuzz PRIVATE -fsanitize=fuzzer)
endif()
# Cash: our own verifier for the spend proof (docs/stark-verifier-spec.md). A library of its own
# with no dependencies.
add_library(primechain_stark STATIC next/src/stark_spend.cpp)
set_target_properties(primechain_stark PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_include_directories(primechain_stark PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/next/include)
target_compile_options(primechain_stark PRIVATE -Wall -Wextra -Wpedantic -O2)
# Cash step 4: Plonky3's own verifier as the second check, a Rust static library built offline from
# third_party/plonky3 and third_party/rust-vendor. A validator needs it, so Rust (cargo) is required
# unless this is a build for mining, wallets or development only.
option(PRIMECHAIN_WITHOUT_PLONKY3 "build without Rust and the second cash verifier (not for a validator)" OFF)
add_library(primechain_stark_both STATIC next/src/stark_plonky3.cpp)
set_target_properties(primechain_stark_both PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_compile_options(primechain_stark_both PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(primechain_stark_both PUBLIC primechain_stark)
if(PRIMECHAIN_WITHOUT_PLONKY3)
    target_compile_definitions(primechain_stark_both PRIVATE PRIMECHAIN_WITHOUT_PLONKY3)
else()
    find_program(PRIMECHAIN_CARGO cargo HINTS $ENV{HOME}/.cargo/bin)
    if(NOT PRIMECHAIN_CARGO)
        message(FATAL_ERROR "Rust (rustc and cargo 1.88 or later) is needed for the second cash verifier; install it, or "
                            "configure with -DPRIMECHAIN_WITHOUT_PLONKY3=ON for a build that is not a validator")
    endif()
    # postcard 1.2.0 (third_party/rust-vendor) needs Rust 1.88 (outside reviewer 1, 2026-12-26).
    execute_process(COMMAND ${PRIMECHAIN_CARGO} --version OUTPUT_VARIABLE PRIMECHAIN_CARGO_VERSION OUTPUT_STRIP_TRAILING_WHITESPACE)
    string(REGEX MATCH "[0-9]+\\.[0-9]+\\.[0-9]+" PRIMECHAIN_CARGO_VERSION "${PRIMECHAIN_CARGO_VERSION}")
    if(PRIMECHAIN_CARGO_VERSION VERSION_LESS 1.88)
        message(FATAL_ERROR "Rust ${PRIMECHAIN_CARGO_VERSION} is too old for the second cash verifier: it needs rustc and cargo 1.88 "
                            "or later (rustup update), or configure with -DPRIMECHAIN_WITHOUT_PLONKY3=ON for a build that is not a validator")
    endif()
    set(PRIMECHAIN_RUST_DIR ${CMAKE_CURRENT_SOURCE_DIR}/next/rust/cash-verifier)
    set(PRIMECHAIN_RUST_LIB ${CMAKE_CURRENT_BINARY_DIR}/rust/release/libprimechain_cash_verifier.a)
    file(GLOB_RECURSE PRIMECHAIN_PLONKY3_SOURCES ${CMAKE_CURRENT_SOURCE_DIR}/third_party/plonky3/*.rs)
    set(PRIMECHAIN_CASH_PROVER ${CMAKE_CURRENT_BINARY_DIR}/primechain-cash-prover)  # the wallet's prover, beside it
    add_custom_command(OUTPUT ${PRIMECHAIN_RUST_LIB} ${PRIMECHAIN_CASH_PROVER}
        COMMAND ${CMAKE_COMMAND} -E env CARGO_TARGET_DIR=${CMAKE_CURRENT_BINARY_DIR}/rust CARGO_TERM_QUIET=true
                ${PRIMECHAIN_CARGO} build --release --offline --locked
        COMMAND ${CMAKE_COMMAND} -E copy ${CMAKE_CURRENT_BINARY_DIR}/rust/release/primechain-cash-prover ${PRIMECHAIN_CASH_PROVER}
        WORKING_DIRECTORY ${PRIMECHAIN_RUST_DIR}
        DEPENDS ${PRIMECHAIN_RUST_DIR}/src/lib.rs ${PRIMECHAIN_RUST_DIR}/src/air.rs
                ${PRIMECHAIN_RUST_DIR}/src/bin/primechain-cash-prover.rs ${PRIMECHAIN_RUST_DIR}/Cargo.toml
                ${PRIMECHAIN_RUST_DIR}/Cargo.lock ${PRIMECHAIN_PLONKY3_SOURCES}
        COMMENT "Building Plonky3's verifier (Rust, a few minutes the first time)" VERBATIM)
    add_custom_target(primechain_plonky3_build DEPENDS ${PRIMECHAIN_RUST_LIB})
    add_dependencies(primechain_stark_both primechain_plonky3_build)
    target_link_libraries(primechain_stark_both PUBLIC ${PRIMECHAIN_RUST_LIB})
endif()
add_executable(primechain-stark-tests next/tests/stark_spend_tests.cpp)
set_target_properties(primechain-stark-tests PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-stark-tests PRIVATE primechain_stark_both)
target_compile_options(primechain-stark-tests PRIVATE -Wall -Wextra -Wpedantic)
set(PRIMECHAIN_STARK_VECTORS ${CMAKE_CURRENT_SOURCE_DIR}/experiments/stark_cash/vectors)
add_test(NAME next_stark_unit COMMAND primechain-stark-tests unit)
add_test(NAME next_stark_vectors COMMAND primechain-stark-tests vectors ${PRIMECHAIN_STARK_VECTORS})
add_test(NAME next_stark_tamper COMMAND primechain-stark-tests tamper ${PRIMECHAIN_STARK_VECTORS} 200)
add_test(NAME next_stark_forgeries COMMAND primechain-stark-tests forgeries ${PRIMECHAIN_STARK_VECTORS})
add_test(NAME next_stark_both COMMAND primechain-stark-tests both ${PRIMECHAIN_STARK_VECTORS} 400)
if(PRIMECHAIN_WITHOUT_PLONKY3)  # nothing to compare with (outside reviewer 1)
    set_tests_properties(next_stark_both PROPERTIES DISABLED TRUE)
endif()
set_tests_properties(next_stark_vectors next_stark_forgeries next_stark_tamper next_stark_both PROPERTIES TIMEOUT 600)
# Cash step 3, part 1: the circuit's hashes and a kind's tree (next/include/primechain_next/cash.hpp).
add_executable(primechain-cash-tests next/tests/cash_tests.cpp)
set_target_properties(primechain-cash-tests PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-cash-tests PRIVATE primechain_next_shared)
target_compile_options(primechain-cash-tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME next_cash_tree COMMAND primechain-cash-tests)
# Curve work (docs/curve-work.md): the checker for extra work on elliptic curves, not yet wired into blocks.
add_executable(primechain-curvework-tests next/tests/curvework_tests.cpp)
set_target_properties(primechain-curvework-tests PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-curvework-tests PRIVATE primechain_next_client)
target_compile_options(primechain-curvework-tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME next_curvework_unit COMMAND primechain-curvework-tests unit)
add_test(NAME next_curvework_vectors COMMAND primechain-curvework-tests vectors)
add_test(NAME next_curvework_refusals COMMAND primechain-curvework-tests refusals)
add_test(NAME next_curvework_finder COMMAND primechain-curvework-tests finder)
add_test(NAME next_curvework_pari COMMAND primechain-curvework-tests pari)
set_tests_properties(next_curvework_pari PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 300)
add_test(NAME next_curvework_staged COMMAND primechain-curvework-tests staged)
add_executable(primechain-next-tests next/tests/next_tests.cpp)
set_target_properties(primechain-next-tests PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-next-tests PRIVATE primechain_next)
target_compile_options(primechain-next-tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME next_codec COMMAND primechain-next-tests codec)
add_test(NAME next_engine_rules COMMAND primechain-next-tests engine)
add_test(NAME next_transfers COMMAND primechain-next-tests transfers)
add_test(NAME next_keys COMMAND primechain-next-tests keys)
add_test(NAME next_notes COMMAND primechain-next-tests notes)
add_test(NAME next_cash COMMAND primechain-next-tests cash ${CMAKE_CURRENT_SOURCE_DIR}/experiments/stark_cash/vectors)
add_test(NAME next_account_liens COMMAND primechain-next-tests account_liens)
add_test(NAME next_banks COMMAND primechain-next-tests banks)
add_test(NAME next_banks_real COMMAND primechain-next-tests banks_real)
add_test(NAME next_pieces COMMAND primechain-next-tests pieces)
add_test(NAME next_pay COMMAND primechain-next-tests pay)
add_test(NAME next_double_vote COMMAND primechain-next-tests doublevote)
add_test(NAME next_curve_work COMMAND primechain-next-tests curvework)
add_test(NAME next_consensus_late_double COMMAND primechain-next-consensus-tests late_double)
add_test(NAME next_consensus_hold COMMAND primechain-next-consensus-tests hold)
add_test(NAME next_consensus_pay COMMAND primechain-next-consensus-tests pay)
set_tests_properties(next_consensus_pay PROPERTIES TIMEOUT 600)
add_test(NAME next_persistence COMMAND primechain-next-tests persistence)
add_test(NAME next_persistence_crash COMMAND primechain-next-tests persistence_crash 60)
set_tests_properties(next_persistence_crash PROPERTIES TIMEOUT 1200)
add_test(NAME next_parameters COMMAND primechain-next-tests parameters)
add_test(NAME next_generated_chain COMMAND primechain-next-tests chain 20000)
add_test(NAME next_memo COMMAND primechain-next-tests memo)
add_test(NAME next_certificates COMMAND primechain-next-tests certificates)
add_test(NAME next_puzzles COMMAND primechain-next-tests puzzles)
add_executable(primechain-next-state-tests next/tests/state_store_tests.cpp)
set_target_properties(primechain-next-state-tests PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-next-state-tests PRIVATE primechain_next)
add_test(NAME next_state_store COMMAND primechain-next-state-tests unit)
add_test(NAME next_state_crash COMMAND primechain-next-state-tests crash 200)
set_tests_properties(next_engine_rules next_transfers next_persistence next_parameters next_generated_chain next_memo next_keys PROPERTIES TIMEOUT 600)
add_executable(primechain-next-rings-tests next/tests/rings_tests.cpp)
set_target_properties(primechain-next-rings-tests PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-next-rings-tests PRIVATE primechain_next)
target_compile_options(primechain-next-rings-tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME next_rings COMMAND primechain-next-rings-tests ${CMAKE_CURRENT_SOURCE_DIR}/experiments/extensions/quadratic_vectors_v2.txt)
# Cubic rings (certificate type 2, docs/degree-sheets.md): the checker against PARI's fields and degree.py's labels.
add_executable(primechain-next-cubic-tests next/tests/cubic_tests.cpp)
set_target_properties(primechain-next-cubic-tests PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-next-cubic-tests PRIVATE primechain_next)
target_compile_options(primechain-next-cubic-tests PRIVATE -Wall -Wextra -Wpedantic)
foreach(mode fields nonpid forms rows corrupt wire mine)
    add_test(NAME next_cubic_${mode} COMMAND primechain-next-cubic-tests ${mode} ${CMAKE_CURRENT_SOURCE_DIR}/experiments/degrees/cubic_vectors.txt)
endforeach()
add_executable(primechain-next-assets-tests next/tests/assets_tests.cpp)
set_target_properties(primechain-next-assets-tests PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-next-assets-tests PRIVATE primechain_next)
target_compile_options(primechain-next-assets-tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME next_assets COMMAND primechain-next-assets-tests unit)
add_test(NAME next_assets_alice COMMAND primechain-next-assets-tests alice)
add_test(NAME next_assets_spend COMMAND primechain-next-assets-tests spend ${CMAKE_CURRENT_SOURCE_DIR}/experiments/nested_rings/spend_vectors.txt)
set_tests_properties(next_assets next_assets_alice next_assets_spend PROPERTIES TIMEOUT 600)
add_executable(primechain-next-ring-open-tests next/tests/ring_open_tests.cpp)
set_target_properties(primechain-next-ring-open-tests PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-next-ring-open-tests PRIVATE primechain_next)
target_compile_options(primechain-next-ring-open-tests PRIVATE -Wall -Wextra -Wpedantic)
foreach(mode race rules payee lien auction governance persistence cap)
    add_test(NAME next_ring_open_${mode} COMMAND primechain-next-ring-open-tests ${mode})
    set_tests_properties(next_ring_open_${mode} PROPERTIES TIMEOUT 600)
endforeach()
add_executable(primechain-next-cubic-engine-tests next/tests/cubic_engine_tests.cpp)
set_target_properties(primechain-next-cubic-engine-tests PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-next-cubic-engine-tests PRIVATE primechain_next)
target_compile_options(primechain-next-cubic-engine-tests PRIVATE -Wall -Wextra -Wpedantic)
foreach(mode gate mine disk)
    add_test(NAME next_cubic_engine_${mode} COMMAND primechain-next-cubic-engine-tests ${mode})
    set_tests_properties(next_cubic_engine_${mode} PROPERTIES TIMEOUT 900)
endforeach()
add_executable(primechain-next-ring-mine-tests next/tests/ring_mine_tests.cpp next/validator/index.cpp
               next/validator/query_socket.cpp next/validator/config.cpp)
set_target_properties(primechain-next-ring-mine-tests PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_include_directories(primechain-next-ring-mine-tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/next/validator)
target_link_libraries(primechain-next-ring-mine-tests PRIVATE primechain_next)
target_compile_options(primechain-next-ring-mine-tests PRIVATE -Wall -Wextra -Wpedantic)
foreach(mode rows compete issuance persistence pause dryrun budget payee account_lien mortgage supply pay)
    add_test(NAME next_ring_mine_${mode} COMMAND primechain-next-ring-mine-tests ${mode}
             ${CMAKE_CURRENT_SOURCE_DIR}/experiments/ring_issuance/a4_vectors.txt)
    set_tests_properties(next_ring_mine_${mode} PROPERTIES TIMEOUT 900)
endforeach()
add_executable(primechain-next-consensus-tests next/tests/consensus_tests.cpp)
set_target_properties(primechain-next-consensus-tests PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-next-consensus-tests PRIVATE primechain_next)
target_compile_options(primechain-next-consensus-tests PRIVATE -Wall -Wextra -Wpedantic)
foreach(mode chain crash g2 partition byzantine4 byzantine3 governance retention header fuzz rejoin)
    add_test(NAME next_consensus_${mode} COMMAND primechain-next-consensus-tests ${mode})
    set_tests_properties(next_consensus_${mode} PROPERTIES TIMEOUT 1800)
endforeach()
add_test(NAME next_consensus_cash COMMAND primechain-next-consensus-tests cash
         ${CMAKE_CURRENT_SOURCE_DIR}/experiments/stark_cash/vectors)  # cash step 3
set_tests_properties(next_consensus_cash PROPERTIES TIMEOUT 900)
foreach(mode rings rings_crash rings_partition rings_byzantine rings_fuzz)  # B3.6
    add_test(NAME next_consensus_${mode} COMMAND primechain-next-consensus-tests ${mode})
    set_tests_properties(next_consensus_${mode} PROPERTIES TIMEOUT 1800)
endforeach()
# A3.2 N2: the validator program (rule 3: one program with subcommands) and its network tests.
execute_process(COMMAND git rev-parse --short=12 HEAD WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
                OUTPUT_VARIABLE PRIMECHAIN_NEXT_BUILD OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
if(NOT PRIMECHAIN_NEXT_BUILD)
    set(PRIMECHAIN_NEXT_BUILD "unknown")
endif()
add_executable(primechain-next-validator next/validator/main.cpp next/validator/config.cpp next/validator/daemon.cpp
               next/validator/blocks.cpp next/validator/index.cpp next/validator/query_socket.cpp
               next/validator/status_file.cpp)
set_target_properties(primechain-next-validator PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-next-validator PRIVATE primechain_next)
target_compile_definitions(primechain-next-validator PRIVATE PRIMECHAIN_NEXT_BUILD="${PRIMECHAIN_NEXT_BUILD}")
target_compile_options(primechain-next-validator PRIVATE -Wall -Wextra -Wpedantic)
# A3.2 N3: the reference miner and wallet (rule 3): the shared library and the public-port client only.
add_library(primechain_next_client STATIC next/clients/client.cpp next/clients/cash_wallet.cpp next/clients/json_out.cpp
            next/clients/pari_finder.cpp)
set_target_properties(primechain_next_client PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_include_directories(primechain_next_client PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/next/clients)
target_link_libraries(primechain_next_client PUBLIC primechain_next_shared)
target_compile_options(primechain_next_client PRIVATE -Wall -Wextra -Wpedantic)
add_executable(primechain-next-miner next/clients/miner.cpp)
set_target_properties(primechain-next-miner PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-next-miner PRIVATE primechain_next_client)
target_compile_options(primechain-next-miner PRIVATE -Wall -Wextra -Wpedantic)
# docs/phone-app.md: the phone core, behind the plain C boundary of next/mobile/pcnext_mobile.h.
# It links the shared library only -- no store, no sockets, no Rust -- so these same sources build
# for Android through the NDK, and the phone is not a second implementation of the wallet.
add_library(primechain_next_mobile STATIC next/mobile/pcnext_mobile.cpp)
set_target_properties(primechain_next_mobile PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON POSITION_INDEPENDENT_CODE ON)
target_include_directories(primechain_next_mobile PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/next/mobile)
target_link_libraries(primechain_next_mobile PUBLIC primechain_next_shared)
target_compile_definitions(primechain_next_mobile PRIVATE PRIMECHAIN_NEXT_BUILD="${PRIMECHAIN_NEXT_BUILD}")
target_compile_options(primechain_next_mobile PRIVATE -Wall -Wextra -Wpedantic)
add_executable(primechain-next-mobile-tests next/mobile/mobile_tests.cpp)
set_target_properties(primechain-next-mobile-tests PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-next-mobile-tests PRIVATE primechain_next_mobile)
target_compile_options(primechain-next-mobile-tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME mobile_core COMMAND primechain-next-mobile-tests)
# Stands in for the app, so the core can be proved against a live chain before any Kotlin exists.
add_executable(primechain-next-mobile-drill next/mobile/drill/mobile_drill.cpp)
set_target_properties(primechain-next-mobile-drill PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-next-mobile-drill PRIVATE primechain_next_mobile)
target_compile_options(primechain-next-mobile-drill PRIVATE -Wall -Wextra -Wpedantic)
# The JNI layer. Android's Gradle builds it against the NDK, which carries jni.h in its sysroot; on
# a machine with a JDK it is built only to be compile-checked, so a signature mistake is caught here
# rather than on somebody's first evening with the app. Where neither exists the target is skipped
# and the rest of the build is unaffected.
# Opt-in off Android, and deliberately so until this file has been compiled at least once here:
# a build that finds a JDK must not start compiling a wrapper nobody has checked.
option(PRIMECHAIN_WITH_JNI "build the phone app's JNI library (needs jni.h)" OFF)
if(ANDROID)
    set(PC_HAVE_JNI ON)
elseif(PRIMECHAIN_WITH_JNI)
    # Not find_package(JNI): that insists on AWT, which a headless JDK does not ship and which a
    # build machine has no reason to. This library needs neither AWT nor libjvm, because every call
    # it makes goes through the JNIEnv function table rather than a symbol, so the headers alone are
    # enough to compile and link it.
    find_path(PC_JNI_INCLUDE jni.h HINTS $ENV{JAVA_HOME}/include /usr/lib/jvm/default-java/include)
    find_path(PC_JNI_MD_INCLUDE jni_md.h HINTS ${PC_JNI_INCLUDE}/linux ${PC_JNI_INCLUDE})
    if(NOT PC_JNI_INCLUDE OR NOT PC_JNI_MD_INCLUDE)
        message(FATAL_ERROR "PRIMECHAIN_WITH_JNI is on but jni.h was not found; set JAVA_HOME")
    endif()
    set(PC_HAVE_JNI ON)
else()
    set(PC_HAVE_JNI OFF)
endif()
if(PC_HAVE_JNI)
    # On Android this is the real thing, the .so the app loads. Elsewhere it is built static and
    # only to be compiled: linking it as a shared object would need every static library under it
    # rebuilt position-independent, and the validator's arithmetic should not pay for a check.
    # Compiling is where a JNI mistake lives anyway -- a wrong signature or a missing include.
    if(ANDROID)
        add_library(pcnext SHARED next/mobile/pcnext_jni.cpp)
    else()
        add_library(pcnext STATIC next/mobile/pcnext_jni.cpp)
    endif()
    set_target_properties(pcnext PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
    target_link_libraries(pcnext PRIVATE primechain_next_mobile)
    if(NOT ANDROID)
        target_include_directories(pcnext PRIVATE ${PC_JNI_INCLUDE} ${PC_JNI_MD_INCLUDE})
    endif()
    target_compile_options(pcnext PRIVATE -Wall -Wextra -Wpedantic)
    message(STATUS "JNI found: the phone app's libpcnext will be built")
else()
    message(STATUS "no jni.h: skipping the phone app's libpcnext")
endif()
add_executable(primechain-next-wallet next/clients/wallet.cpp)
set_target_properties(primechain-next-wallet PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-next-wallet PRIVATE primechain_next_client)
target_compile_options(primechain-next-wallet PRIVATE -Wall -Wextra -Wpedantic)
# The reference bank service's protocol server (docs/reference-bank.md).
add_executable(primechain-next-bank next/clients/bank.cpp)
set_target_properties(primechain-next-bank PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-next-bank PRIVATE primechain_next_client)
target_compile_options(primechain-next-bank PRIVATE -Wall -Wextra -Wpedantic)
# The JSON writers the explorer and the gateway share (next/clients/json_out.hpp). They had no tests
# until step 3 of the gateway made two programs depend on them, and the supply arithmetic is a claim
# about the chain's money rather than a matter of formatting.
add_executable(primechain-next-json-tests next/tests/json_out_tests.cpp)
set_target_properties(primechain-next-json-tests PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-next-json-tests PRIVATE primechain_next_client)
target_compile_options(primechain-next-json-tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME next_json_writers COMMAND primechain-next-json-tests)

# T1b: the reference explorer (docs/t1b-commands.md, "Explorer"): asks a follower's query socket.
add_executable(primechain-next-explorer next/clients/explorer.cpp)
set_target_properties(primechain-next-explorer PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-next-explorer PRIVATE primechain_next_client)
target_compile_options(primechain-next-explorer PRIVATE -Wall -Wextra -Wpedantic)
# The wallet gateway (docs/wallet-gateway.md): HTTP/JSON for thin clients, over a follower's query
# socket and a node's public port. Holds no key; relays signed submissions without reading them.
add_executable(primechain-next-gateway next/clients/gateway.cpp)
set_target_properties(primechain-next-gateway PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-next-gateway PRIVATE primechain_next_client)
target_compile_options(primechain-next-gateway PRIVATE -Wall -Wextra -Wpedantic)
# The curve service (docs/curve-service.md): recomputes and keeps the curve work's fields and curves
# outside the validators and the follower.
add_executable(primechain-next-curves next/clients/curves.cpp)
set_target_properties(primechain-next-curves PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-next-curves PRIVATE primechain_next_client)
target_compile_options(primechain-next-curves PRIVATE -Wall -Wextra -Wpedantic)
add_executable(primechain-next-net-tests next/tests/net_tests.cpp next/validator/config.cpp)
set_target_properties(primechain-next-net-tests PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_include_directories(primechain-next-net-tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/next/validator)
target_link_libraries(primechain-next-net-tests PRIVATE primechain_next primechain_next_client)
target_compile_options(primechain-next-net-tests PRIVATE -Wall -Wextra -Wpedantic)
add_dependencies(primechain-next-net-tests primechain-next-validator primechain-next-miner primechain-next-wallet
                 primechain-next-explorer)
# Ports: 19340 and up on 127.0.0.1, a block of 10 per test for validator links, and the public ports
# 60 above them (19400 and up) (never 8339-8341 or 9339-9341).
set(PCNEXT_NET_ARGS $<TARGET_FILE:primechain-next-validator>)
set(PCNEXT_PUBLIC_ARGS $<TARGET_FILE:primechain-next-validator> $<TARGET_FILE:primechain-next-miner>
    $<TARGET_FILE:primechain-next-wallet>)
add_test(NAME next_net_state COMMAND primechain-next-net-tests state)
add_test(NAME next_net_three COMMAND primechain-next-net-tests three ${PCNEXT_PUBLIC_ARGS} 19340)
add_test(NAME next_net_restart COMMAND primechain-next-net-tests restart ${PCNEXT_PUBLIC_ARGS} 19350)
add_test(NAME next_net_handshake COMMAND primechain-next-net-tests handshake ${PCNEXT_NET_ARGS} 19360)
add_test(NAME next_net_corrupt COMMAND primechain-next-net-tests corrupt ${PCNEXT_NET_ARGS} 19370)
# A3.2 N3: the public port, the reference miner and wallet.
add_test(NAME next_net_public COMMAND primechain-next-net-tests public ${PCNEXT_PUBLIC_ARGS} 19440)
add_test(NAME next_net_public_flood COMMAND primechain-next-net-tests flood ${PCNEXT_PUBLIC_ARGS} 19450)
add_test(NAME next_net_public_limits COMMAND primechain-next-net-tests limits ${PCNEXT_PUBLIC_ARGS} 19460)
add_test(NAME next_net_public_caps COMMAND primechain-next-net-tests conncaps ${PCNEXT_PUBLIC_ARGS} 19470)
add_test(NAME next_net_public_backoff COMMAND primechain-next-net-tests backoff ${PCNEXT_PUBLIC_ARGS} 19480)
add_test(NAME next_net_public_wallet COMMAND primechain-next-net-tests wallet ${PCNEXT_PUBLIC_ARGS} 19490)
add_test(NAME next_net_public_cash COMMAND primechain-next-net-tests cash ${PCNEXT_PUBLIC_ARGS} 19500)  # cash step 5
add_test(NAME next_net_public_stall COMMAND primechain-next-net-tests stall ${PCNEXT_PUBLIC_ARGS} 19510)  # a line that stalls (2026-12-26)
add_test(NAME next_net_public_miners COMMAND primechain-next-net-tests miners ${PCNEXT_PUBLIC_ARGS} 19520)  # curve work, two miners (2027-01-02)
add_test(NAME next_net_public_miners_pari COMMAND primechain-next-net-tests miners_pari ${PCNEXT_PUBLIC_ARGS} 19530)
add_test(NAME next_miner_curve_check COMMAND primechain-next-miner curve-check --bits 128 --items 4)
add_test(NAME next_miner_curve_check_no_pari COMMAND primechain-next-miner curve-check --gp no-such-gp)
set_tests_properties(next_miner_curve_check PROPERTIES PASS_REGULAR_EXPRESSION "4 curves of 128 bits found and checked|apt install pari-gp")
set_tests_properties(next_miner_curve_check_no_pari PROPERTIES PASS_REGULAR_EXPRESSION "NOT READY.*apt install pari-gp")
set_tests_properties(next_net_public_miners next_net_public_miners_pari PROPERTIES TIMEOUT 600 RUN_SERIAL TRUE SKIP_RETURN_CODE 77)
set_tests_properties(next_net_public_cash PROPERTIES TIMEOUT 1500 RUN_SERIAL TRUE)
add_test(NAME next_net_public_mempool COMMAND primechain-next-net-tests mempool)
# A3.2 N4: catch-up from block files and follower mode. Links 19700 and up, public ports 100 above,
# block-file ports 100 below (19600 and up).
add_test(NAME next_net_catchup COMMAND primechain-next-net-tests catchup ${PCNEXT_PUBLIC_ARGS} 19700)
add_test(NAME next_net_catchup_behind COMMAND primechain-next-net-tests catchup_behind ${PCNEXT_PUBLIC_ARGS} 19710)
add_test(NAME next_net_catchup_resume COMMAND primechain-next-net-tests catchup_resume ${PCNEXT_PUBLIC_ARGS} 19720)
add_test(NAME next_net_catchup_badpeer COMMAND primechain-next-net-tests catchup_badpeer ${PCNEXT_PUBLIC_ARGS} 19730)
add_test(NAME next_net_catchup_rollback COMMAND primechain-next-net-tests catchup_rollback ${PCNEXT_PUBLIC_ARGS} 19740)
add_test(NAME next_net_catchup_maximal COMMAND primechain-next-net-tests catchup_maximal)
add_test(NAME next_net_catchup_speed COMMAND primechain-next-net-tests catchup_speed ${PCNEXT_PUBLIC_ARGS} 19750)
add_test(NAME next_net_follow COMMAND primechain-next-net-tests follow ${PCNEXT_PUBLIC_ARGS} 19760)
add_test(NAME next_net_catchup_setchange COMMAND primechain-next-net-tests catchup_setchange ${PCNEXT_PUBLIC_ARGS} 19770)
add_test(NAME next_net_catchup_fault COMMAND primechain-next-net-tests catchup_fault ${PCNEXT_PUBLIC_ARGS} 19780)
# T1a: a follower's index and query socket (tests 1, 3 and 5 at the process level).
add_test(NAME next_net_index COMMAND primechain-next-net-tests index ${PCNEXT_PUBLIC_ARGS} 19790)
set_tests_properties(next_net_catchup next_net_catchup_behind next_net_catchup_resume next_net_catchup_badpeer
                     next_net_catchup_rollback next_net_catchup_maximal next_net_follow next_net_catchup_setchange next_net_catchup_fault
                     next_net_index PROPERTIES TIMEOUT 900 RUN_SERIAL TRUE)
set_tests_properties(next_net_catchup_speed PROPERTIES TIMEOUT 2400 RUN_SERIAL TRUE)
# The N1 carry-overs: items per block and the builders' size stop (engine), the ring batch's size stop.
add_test(NAME next_net_caps COMMAND primechain-next-tests caps)
add_test(NAME next_net_ring_size COMMAND primechain-next-ring-mine-tests size
         ${CMAKE_CURRENT_SOURCE_DIR}/experiments/ring_issuance/a4_vectors.txt)
set_tests_properties(next_net_state next_net_three next_net_restart next_net_handshake next_net_corrupt
                     next_net_caps next_net_ring_size next_net_public next_net_public_flood next_net_public_limits
                     next_net_public_caps next_net_public_backoff next_net_public_wallet next_net_public_stall next_net_public_mempool
                     PROPERTIES TIMEOUT 600 RUN_SERIAL TRUE)
# A3.2 N5: the local testnet (docs/local-testnet.md): the fault relay, and the simulation's scenarios
# against real processes (3 validators through the relay, a follower, two reference miners, the wallet),
# driven by next/tools/testnet/scenarios.py. Ports 19900-20019 (a block of 30 per test).
add_executable(primechain-next-relay next/tools/relay.cpp)
set_target_properties(primechain-next-relay PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_compile_options(primechain-next-relay PRIVATE -Wall -Wextra -Wpedantic)
find_program(PCNEXT_PYTHON3 python3)
if(PCNEXT_PYTHON3)
    set(PCNEXT_TESTNET_PORT 19900)
    foreach(mode crash catchup partition loss)
        add_test(NAME next_testnet_${mode}
                 COMMAND ${PCNEXT_PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/next/tools/testnet/scenarios.py ${mode}
                         $<TARGET_FILE_DIR:primechain-next-validator> ${PCNEXT_TESTNET_PORT})
        set_tests_properties(next_testnet_${mode} PROPERTIES TIMEOUT 900 RUN_SERIAL TRUE)
        math(EXPR PCNEXT_TESTNET_PORT "${PCNEXT_TESTNET_PORT} + 30")
    endforeach()
else()
    message(STATUS "python3 not found: the next_testnet_* tests are not registered")
endif()
# T1a: the follower's index and its query answers, in process (docs/t1-plan.md tests 1-5).
add_executable(primechain-next-index-tests next/tests/index_tests.cpp next/validator/index.cpp
               next/validator/query_socket.cpp next/validator/config.cpp)
set_target_properties(primechain-next-index-tests PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_include_directories(primechain-next-index-tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/next/validator)
target_link_libraries(primechain-next-index-tests PRIVATE primechain_next)
target_compile_options(primechain-next-index-tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME next_index_codec COMMAND primechain-next-index-tests codec)
add_test(NAME next_index_rebuild COMMAND primechain-next-index-tests rebuild 2000)
add_test(NAME next_index_crash COMMAND primechain-next-index-tests crash)
add_test(NAME next_index_factor COMMAND primechain-next-index-tests factor 400)
set_tests_properties(next_index_codec next_index_rebuild next_index_crash next_index_factor PROPERTIES TIMEOUT 1200)
# B3.7 measurement programs: built only on request (not in `all`, no ctest entries).
# See docs/b3.7-measurements.md.
add_executable(primechain-next-ring-bench EXCLUDE_FROM_ALL next/bench/ring_bench.cpp)
set_target_properties(primechain-next-ring-bench PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-next-ring-bench PRIVATE primechain_next)
target_compile_options(primechain-next-ring-bench PRIVATE -Wall -Wextra -Wpedantic)
add_executable(primechain-next-consensus-bench EXCLUDE_FROM_ALL next/bench/consensus_bench.cpp)
set_target_properties(primechain-next-consensus-bench PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-next-consensus-bench PRIVATE primechain_next)
target_compile_options(primechain-next-consensus-bench PRIVATE -Wall -Wextra -Wpedantic -Wno-unused-function)
add_executable(primechain-next-cost-bench EXCLUDE_FROM_ALL next/bench/cost_bench.cpp)  # B3.8 calibration
set_target_properties(primechain-next-cost-bench PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(primechain-next-cost-bench PRIVATE primechain_next)
target_compile_options(primechain-next-cost-bench PRIVATE -Wall -Wextra -Wpedantic)

option(PRIMECHAIN_BUILD_EXPERIMENTS "Build offline PrimeChain Next experiments" OFF)
if(PRIMECHAIN_BUILD_EXPERIMENTS)
    add_executable(primechain-round-change-model-tests
        experiments/prime_blocks/round_change_model_tests.cpp
    )
    target_compile_options(primechain-round-change-model-tests PRIVATE -Wall -Wextra -Wpedantic)
    add_test(NAME round_change_v1_model COMMAND primechain-round-change-model-tests)
    set_tests_properties(round_change_v1_model PROPERTIES TIMEOUT 120)
    add_executable(primechain-two-phase-model-tests
        experiments/prime_blocks/two_phase_model_tests.cpp
    )
    target_compile_options(primechain-two-phase-model-tests PRIVATE -Wall -Wextra -Wpedantic)
    add_test(NAME round_change_two_phase_model COMMAND primechain-two-phase-model-tests)
    set_tests_properties(round_change_two_phase_model PROPERTIES TIMEOUT 180)
    if(PRIMECHAIN_GMPXX_INCLUDE AND PRIMECHAIN_GMP_LIBRARY AND PRIMECHAIN_GMPXX_LIBRARY)
        add_executable(primechain-quadratic-cert-tests
            experiments/extensions/quadratic_certs.cpp
            experiments/extensions/quadratic_tests.cpp
        )
        target_include_directories(primechain-quadratic-cert-tests PRIVATE ${PRIMECHAIN_GMPXX_INCLUDE})
        target_link_libraries(primechain-quadratic-cert-tests PRIVATE ${PRIMECHAIN_GMPXX_LIBRARY} ${PRIMECHAIN_GMP_LIBRARY})
        target_compile_options(primechain-quadratic-cert-tests PRIVATE -Wall -Wextra -Wpedantic)
        add_test(NAME quadratic_field_certificates
            COMMAND primechain-quadratic-cert-tests ${CMAKE_CURRENT_SOURCE_DIR}/experiments/extensions/quadratic_vectors.txt)
        set_tests_properties(quadratic_field_certificates PROPERTIES TIMEOUT 120)
    else()
        message(STATUS "GMP (libgmp-dev) not found: skipping extension certificate experiments")
    endif()
endif()
