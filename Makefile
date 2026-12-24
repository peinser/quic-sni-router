BUILD_DIR ?= build
BUILD_TYPE ?= Debug
CMAKE_GENERATOR ?=
IMAGE_REPO ?= ghcr.io/peinser/quic-sni-router
BASE_IMAGE ?=
QSR_VERSION ?= $(shell awk '/VERSION/ && /quic-sni-router/ { print $$3; exit }' CMakeLists.txt)
IMAGE_TAG ?= $(QSR_VERSION)-$(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
QSR_CPU_TARGET ?=
QSR_ENABLE_LTO ?= OFF
QSR_ENABLE_PACKET_DEBUG ?= OFF
DOCKER ?= docker
CLANG ?= clang
FUZZ_SECONDS ?= 60

.PHONY: help configure build format lint test test-e2e test-e2e-flows test-e2e-fragmented test-e2e-idle test-e2e-rebind test-e2e-reverse test-e2e-reload test-e2e-ipv6-routing test-loadtest fuzz-smoke sanitize benchmark benchmark-native docker-build clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

configure: ## Configure CMake build
	@if [ -f "$(BUILD_DIR)/CMakeCache.txt" ] && ! grep -q "^CMAKE_HOME_DIRECTORY:INTERNAL=$$(pwd)$$" "$(BUILD_DIR)/CMakeCache.txt"; then \
		echo "Removing stale CMake cache in $(BUILD_DIR)"; \
		cmake -E rm -rf "$(BUILD_DIR)"; \
	fi
	cmake -S . -B $(BUILD_DIR) $(if $(CMAKE_GENERATOR),-G $(CMAKE_GENERATOR),) -DCMAKE_BUILD_TYPE=$(BUILD_TYPE) -DQSR_CPU_TARGET=$(QSR_CPU_TARGET) -DQSR_ENABLE_LTO=$(QSR_ENABLE_LTO) -DQSR_ENABLE_PACKET_DEBUG=$(QSR_ENABLE_PACKET_DEBUG)

build: configure ## Build router and tests
	cmake --build $(BUILD_DIR)

format: ## Format C sources
	clang-format -i include/qsr/*.h src/*.c tests/unit/*.c tests/fuzz/*.c tests/bench/*.c

lint: configure ## Run static checks available on the host
	@if command -v clang-tidy >/dev/null 2>&1; then \
		clang-tidy -p $(BUILD_DIR) src/*.c tests/unit/*.c; \
	else \
		echo "clang-tidy unavailable; run lint in the devcontainer or CI"; \
		if [ -n "$$GITHUB_ACTIONS" ]; then exit 1; fi; \
	fi
	@if command -v cppcheck >/dev/null 2>&1; then \
		cppcheck --enable=warning,style,performance,portability --error-exitcode=1 --std=c11 --inline-suppr -Iinclude src tests; \
	else \
		echo "cppcheck unavailable; run lint in the devcontainer or CI"; \
		if [ -n "$$GITHUB_ACTIONS" ]; then exit 1; fi; \
	fi

test: build ## Run unit tests
	ctest --test-dir $(BUILD_DIR) --output-on-failure

test-e2e: ## Run Docker HTTP/3 end-to-end test
	tests/e2e/http3/run.sh

test-e2e-flows: ## Run Docker per-flow upstream isolation e2e test
	tests/e2e/flows/run.sh

test-e2e-fragmented: ## Run Docker out-of-order fragmented Initial e2e test
	tests/e2e/fragmented/run.sh

test-e2e-rebind: ## Run Docker NAT-rebind-on-aged-connection e2e test
	tests/e2e/rebind/run.sh

test-e2e-idle: ## Run Docker backend-idle timeout end-to-end test
	tests/e2e/idle/run.sh

test-e2e-reverse: ## Run Docker reverse-tuple stale reset routing e2e test
	tests/e2e/reverse/run.sh

test-e2e-reload: ## Run Docker hot-reload end-to-end test
	tests/e2e/reload/run.sh

test-e2e-ipv6-routing: ## Run Docker IPv6 asymmetric reply-routing regression
	bash tests/e2e/ipv6-routing/run.sh

test-e2e-transparent: build ## Run netns transparent-mode return-path test
	tests/e2e/transparent/run.sh

test-loadtest: ## Run Docker loadtest (10 backends, sustained concurrent QUIC)
	tests/e2e/loadtest/run.sh

fuzz-smoke: ## Build fuzzers and run each for FUZZ_SECONDS (default 60)
	@set -e; if ! printf '%s\n' 'int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) { (void)data; (void)size; return 0; }' | $(CLANG) -fsanitize=fuzzer -x c - -o /tmp/qsr-fuzzer-check >/dev/null 2>&1; then \
		echo "libFuzzer runtime is unavailable for $(CLANG); run this target in the devcontainer or CI"; \
		if [ -n "$$GITHUB_ACTIONS" ]; then exit 1; fi; \
	else \
		if [ -f "$(BUILD_DIR)-fuzz/CMakeCache.txt" ] && ! grep -q "^CMAKE_HOME_DIRECTORY:INTERNAL=$$(pwd)$$" "$(BUILD_DIR)-fuzz/CMakeCache.txt"; then \
			echo "Removing stale CMake cache in $(BUILD_DIR)-fuzz"; \
			cmake -E rm -rf "$(BUILD_DIR)-fuzz"; \
		fi; \
		cmake -S . -B $(BUILD_DIR)-fuzz $(if $(CMAKE_GENERATOR),-G $(CMAKE_GENERATOR),) -DCMAKE_BUILD_TYPE=Debug -DQSR_BUILD_FUZZERS=ON -DCMAKE_C_COMPILER=$(CLANG); \
		cmake --build $(BUILD_DIR)-fuzz; \
		mkdir -p $(BUILD_DIR)-fuzz/corpus/initial $(BUILD_DIR)-fuzz/corpus/frames $(BUILD_DIR)-fuzz/corpus/tls $(BUILD_DIR)-fuzz/corpus/quic_lb; \
		$(BUILD_DIR)-fuzz/qsr_dataplane_tests $(BUILD_DIR)-fuzz/corpus; \
		$(BUILD_DIR)-fuzz/fuzz_quic_initial -max_total_time=$(FUZZ_SECONDS) $(BUILD_DIR)-fuzz/corpus/initial; \
		$(BUILD_DIR)-fuzz/fuzz_quic_frames -max_total_time=$(FUZZ_SECONDS) $(BUILD_DIR)-fuzz/corpus/frames; \
		$(BUILD_DIR)-fuzz/fuzz_tls_client_hello -max_total_time=$(FUZZ_SECONDS) $(BUILD_DIR)-fuzz/corpus/tls; \
		$(BUILD_DIR)-fuzz/fuzz_quic_lb -max_total_time=$(FUZZ_SECONDS) $(BUILD_DIR)-fuzz/corpus/quic_lb; \
	fi

sanitize: ## Run unit tests under ASAN/UBSAN
	@if [ -f "$(BUILD_DIR)-sanitize/CMakeCache.txt" ] && ! grep -q "^CMAKE_HOME_DIRECTORY:INTERNAL=$$(pwd)$$" "$(BUILD_DIR)-sanitize/CMakeCache.txt"; then \
		echo "Removing stale CMake cache in $(BUILD_DIR)-sanitize"; \
		cmake -E rm -rf "$(BUILD_DIR)-sanitize"; \
	fi
	cmake -S . -B $(BUILD_DIR)-sanitize $(if $(CMAKE_GENERATOR),-G $(CMAKE_GENERATOR),) -DCMAKE_BUILD_TYPE=Debug -DQSR_ENABLE_SANITIZERS=ON -DCMAKE_C_COMPILER=$(CLANG)
	cmake --build $(BUILD_DIR)-sanitize
	ctest --test-dir $(BUILD_DIR)-sanitize --output-on-failure

benchmark: ## Run table lookup and loopback forwarding benchmarks
	@if [ -f "$(BUILD_DIR)-bench/CMakeCache.txt" ] && ! grep -q "^CMAKE_HOME_DIRECTORY:INTERNAL=$$(pwd)$$" "$(BUILD_DIR)-bench/CMakeCache.txt"; then \
		echo "Removing stale CMake cache in $(BUILD_DIR)-bench"; \
		cmake -E rm -rf "$(BUILD_DIR)-bench"; \
	fi
	cmake -S . -B $(BUILD_DIR)-bench $(if $(CMAKE_GENERATOR),-G $(CMAKE_GENERATOR),) -DCMAKE_BUILD_TYPE=Release -DQSR_BUILD_BENCHMARKS=ON -DQSR_CPU_TARGET=$(QSR_CPU_TARGET) -DQSR_ENABLE_LTO=$(QSR_ENABLE_LTO) -DQSR_ENABLE_PACKET_DEBUG=$(QSR_ENABLE_PACKET_DEBUG)
	cmake --build $(BUILD_DIR)-bench
	$(BUILD_DIR)-bench/bench_dataplane
	@if [ -x "$(BUILD_DIR)-bench/bench_forward" ]; then \
		mkdir -p $(BUILD_DIR)-bench/corpus/initial $(BUILD_DIR)-bench/corpus/frames $(BUILD_DIR)-bench/corpus/tls $(BUILD_DIR)-bench/corpus/quic_lb; \
		$(BUILD_DIR)-bench/qsr_dataplane_tests $(BUILD_DIR)-bench/corpus >/dev/null 2>&1 && \
		$(BUILD_DIR)-bench/bench_forward $(BUILD_DIR)-bench/quic-sni-router $(BUILD_DIR)-bench/corpus/initial/connection-a; \
	fi

benchmark-native: ## Run benchmarks with host CPU tuning and LTO
	$(MAKE) benchmark QSR_CPU_TARGET=native QSR_ENABLE_LTO=ON BUILD_DIR=$(BUILD_DIR)-native

docker-build: ## Build production container image
	$(DOCKER) build \
		$(if $(BASE_IMAGE),--build-arg BASE_IMAGE=$(BASE_IMAGE),) \
		--build-arg VERSION=$(IMAGE_TAG) \
		--build-arg REVISION=$$(git rev-parse HEAD 2>/dev/null || echo unknown) \
		--build-arg CREATED=$$(date -u +%Y-%m-%dT%H:%M:%SZ) \
		--build-arg QSR_CPU_TARGET=$(QSR_CPU_TARGET) \
		--build-arg QSR_ENABLE_LTO=$(QSR_ENABLE_LTO) \
		--build-arg QSR_ENABLE_PACKET_DEBUG=$(QSR_ENABLE_PACKET_DEBUG) \
		-f docker/Dockerfile \
		-t $(IMAGE_REPO):$(IMAGE_TAG) .

clean: ## Remove build outputs
	rm -rf $(BUILD_DIR) $(BUILD_DIR)-fuzz $(BUILD_DIR)-sanitize $(BUILD_DIR)-bench ${BUILD_DIR}-native ${BUILD_DIR}-devcontainer ${BUILD_DIR}-devcontainer-fuzz ${BUILD_DIR}-devcontainer-sanitize ${BUILD_DIR}-devcontainer-test ${BUILD_DIR}-native-bench ${BUILD_DIR}-native-check
