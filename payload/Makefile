# iQOO Z9 5G payload build
#
# The app payload is rebuilt from payload/src. The APK downloads the two
# verified, exact-kernel artifacts from the GitHub release at install time.

ANDROID_NDK_HOME ?= $(if $(ANDROID_NDK_ROOT),$(ANDROID_NDK_ROOT),$(if $(ANDROID_HOME),$(ANDROID_HOME)/ndk/28.2.13676358,))
API ?= 35

ifeq ($(strip $(ANDROID_NDK_HOME)),)
$(error Set ANDROID_NDK_HOME to your Android NDK 28.2.13676358 directory)
endif

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
HOST_TAG := $(firstword $(notdir $(wildcard $(ANDROID_NDK_HOME)/toolchains/llvm/prebuilt/darwin-*)))
else
HOST_TAG := $(firstword $(notdir $(wildcard $(ANDROID_NDK_HOME)/toolchains/llvm/prebuilt/linux-*)))
endif
NDK_BIN := $(ANDROID_NDK_HOME)/toolchains/llvm/prebuilt/$(HOST_TAG)/bin
CC := $(NDK_BIN)/aarch64-linux-android$(API)-clang

# Per-device build: TARGET_VARIANT selects the target profile header and the
# build directory, so both variants can be produced from the same tree.
TARGET_VARIANT ?= iqoo-z9-5g
ifeq ($(TARGET_VARIANT),pd2361)
TARGET_HEADER := targets/pd2361/target.h
else ifeq ($(TARGET_VARIANT),iqoo-z9-5g)
TARGET_HEADER := targets/iqoo-z9-5g/target.h
else
$(error Unknown TARGET_VARIANT '$(TARGET_VARIANT)'; expected iqoo-z9-5g or pd2361)
endif

# Stack carrier is per-target: on pd2361 (Snapdragon 7 Gen 3) the sigreturn
# fpsimd local sits at depth 0x2c0, shallower than the stale waiter at depth
# 0x308, so only the MCAST writer reaches it; iqoo-z9-5g (Dimensity 7200) is
# device-verified with the sigreturn writer.
ifeq ($(TARGET_VARIANT),pd2361)
STACK_WRITER ?= 1
else
STACK_WRITER ?= 2
endif

SRC_DIR := $(CURDIR)/src
BUILD_DIR := $(CURDIR)/build/$(TARGET_VARIANT)
ARTIFACTS_DIR := $(CURDIR)/artifacts

COMMON_CFLAGS := -O2 -g0 -Wall -Wextra \
  -Wno-unused-parameter -Wno-sign-compare \
  -I$(SRC_DIR) -DTARGET_HEADER='"$(TARGET_HEADER)"'

PRELOAD_SRCS := \
  $(SRC_DIR)/main.c $(SRC_DIR)/util.c $(SRC_DIR)/slide.c \
  $(SRC_DIR)/fops.c $(SRC_DIR)/pipe.c $(SRC_DIR)/root.c $(SRC_DIR)/preload.c

APP_SRCS := \
  $(SRC_DIR)/main.c $(SRC_DIR)/util.c $(SRC_DIR)/slide_app.c \
  $(SRC_DIR)/fops.c $(SRC_DIR)/pipe.c $(SRC_DIR)/root.c $(SRC_DIR)/preload.c

PRELOAD := $(BUILD_DIR)/cve-2026-43499
APP_PAYLOAD := $(BUILD_DIR)/cve-2026-43499-app.so
ROOT_HELPER := $(BUILD_DIR)/cve-2026-43499-root

.PHONY: all payload verify clean info

all: payload

payload: $(PRELOAD) $(APP_PAYLOAD) $(ROOT_HELPER)

$(BUILD_DIR):
	mkdir -p $@

$(PRELOAD): $(PRELOAD_SRCS) $(SRC_DIR)/$(TARGET_HEADER) | $(BUILD_DIR)
	$(CC) -fPIC $(COMMON_CFLAGS) $(PRELOAD_SRCS) -shared -pthread -o $@

$(APP_PAYLOAD): $(APP_SRCS) $(SRC_DIR)/$(TARGET_HEADER) | $(BUILD_DIR)
	$(CC) -DAPP_PAYLOAD=1 -DSLIDE_STACK_WRITER=$(STACK_WRITER) -fPIC \
	  $(COMMON_CFLAGS) $(APP_SRCS) -shared -pthread -o $@

$(ROOT_HELPER): $(SRC_DIR)/su_daemon.c Makefile | $(BUILD_DIR)
	$(CC) -DKSU_LOADER_PATH='"/data/local/tmp/ksud-iqoo-z9-5g"' \
	  -fPIE -pie -O2 -g0 -Wall -Wextra $< -ldl -o $@

verify: payload
	@test -s $(ARTIFACTS_DIR)/ksud-iqoo-z9-5g || (echo "missing verified ksud artifact" >&2; exit 1)
	@shasum -a 256 $(APP_PAYLOAD) $(ARTIFACTS_DIR)/ksud-iqoo-z9-5g

info:
	@echo "ANDROID_NDK_HOME=$(ANDROID_NDK_HOME)"
	@echo "CC=$(CC)"
	@echo "STACK_WRITER=$(STACK_WRITER)"
	@echo "ARTIFACTS_DIR=$(ARTIFACTS_DIR)"

clean:
	rm -rf $(BUILD_DIR)
