#
#  The "build eapol_test" makefile contains only a definition of
#  EAPOL_TEST, which is where the binary is located.
#
#  But, we only try to build eapol_test if we're building _any_ tests.
#
#  If we're not running tests, OR if EAPOL_TEST isn't defined, then we
#  skip the rest of these tests.
#
ifneq "$(findstring test,$(MAKECMDGOALS))" ""
# define where the EAPOL_TEST is located.  If necessary, build it.
$(BUILD_DIR)/tests/eapol_test/eapol_test.mk: | $(BUILD_DIR)/tests/eapol_test
	${Q}echo "EAPOL_TEST=" $(shell $(top_srcdir)/scripts/ci/eapol_test-build.sh) > $@

# include the above definition.  If the "mk" file doesn't exist, then the preceding
# rule will cause it to be build.
-include $(BUILD_DIR)/tests/eapol_test/eapol_test.mk

#  A helpful target which causes eapol_test to be built, BUT does not run the
#  "test.eap" targets.
.PHONY:
eapol_test:
	@echo EAPOL_TEST=$(EAPOL_TEST)
endif

#
#	Tests for EAP support
#
TEST := test.eap

ifneq "$(EAPOL_TEST)" ""
$(eval $(call TEST_BOOTSTRAP))

TEST_PATH := ${top_srcdir}/src/tests/eapol_test
CONFIG_PATH := $(TEST_PATH)/config
GDB_LOG := $(OUTPUT)/gdb.log
TEST_BIN := $(BUILD_DIR)/bin/local

#
#   We use the stock raddb modules to help detect typos and other issues
#
RADDB_PATH := $(top_builddir)/raddb

#
#   Increase the eapol_test timeout when running under sanitizers, as the
#   additional overhead can cause EAP conversations to take much longer.
#
ifneq "$(findstring sanitize,$(CFLAGS))"  ""
EAPOL_TEST_TIMEOUT := 30
else
EAPOL_TEST_TIMEOUT := 10
endif

#
#   This ensures that FreeRADIUS uses modules from the build directory
#
EAP_TARGETS      := $(filter rlm_eap_%,$(ALL_TGTS))
EAP_TYPES        := $(patsubst rlm_eap_%.la,%,$(EAP_TARGETS))
#
#  Discover both `<type>*.conf` (positive tests) and `fail-<type>*.conf`
#  (negative tests where eapol_test is expected to fail but the server
#  must remain alive).
#
EAPOL_TEST_FILES := $(foreach x,$(EAP_TYPES),$(wildcard $(DIR)/$(x)*.conf) $(wildcard $(DIR)/fail-$(x)*.conf))

#
#  When a test's `.conf` file contains an `EAPOL_TEST_CLIENT: <program>`
#  line, the makefile runs `<program>` from `src/tests/eapol_test/` with
#  Python 3, instead of running eapol_test.  The makefile passes the port,
#  the secret, and the path of the server log to the program as arguments.
#  The program must exit 0 when the test passes.  `EAPOL_TEST_EXPECT` checks
#  the output of the program, in the same way as the eapol_test log.  When
#  the build host has no Python 3 interpreter, the makefile skips every test
#  that has an `EAPOL_TEST_CLIENT` line.
#
EAPOL_PYTHON := $(shell python3 -c 'import hashlib, hmac, socket, struct' 2>/dev/null && command -v python3)
ifeq "$(EAPOL_PYTHON)" ""
EAPOL_TEST_FILES := $(filter-out $(shell grep -l "EAPOL_TEST_CLIENT:" $(EAPOL_TEST_FILES) /dev/null),$(EAPOL_TEST_FILES))
endif
EAPOL_OK_FILES	 := $(patsubst $(DIR)/%.conf,$(OUTPUT)/%.ok,$(EAPOL_TEST_FILES))
EAP_TESTS        := $(sort $(patsubst $(DIR)/%.conf,%,$(EAPOL_TEST_FILES)))

#
#  Add rules so that we can run individual tests for each EAP method.
#
define ADD_TEST_EAP
test.eap.${1}: $(OUTPUT)/${1}.ok

test.eap.help: TEST_EAP_HELP += test.eap.${1}

ifeq "$(PACKAGE_TEST)" ""
#
#  Ensure that we run
#
$(OUTPUT)/${1}.ok:  $(patsubst %,rlm_eap_%.la,$(word 1,$(subst -, ,$(patsubst fail-%,%,${1}))))
endif

endef
$(foreach x,$(patsubst $(DIR)/%.conf,%,$(EAPOL_TEST_FILES)),$(eval $(call ADD_TEST_EAP,$x)))

ifeq "$(PACKAGE_TEST)" ""
#
#  The EAP-MSCHAPv2 module calls MSCHAP to do the dirty work.
#
$(OUTPUT)/mschapv2.ok: rlm_mschap.la

#
#  The server loads its protocol and module libraries at run time, so make
#  needs telling about them.  The list comes from the config itself.
#
#  This has to come before the foreach below, which reassigns TEST.
#
$(eval $(call TEST_CONFIG_LIBS,$(DIR)/config/servers.conf,$(EAPOL_OK_FILES)))
endif

#
#  Generic rules to start / stop the radius service.
#
include src/tests/radiusd.mk

define ADD_TEST_EAP_OUTPUT
$(OUTPUT)/${1}:
	${Q}mkdir -p $$@
endef

#
#  Setup rules to spawn a different RADIUSD instance for each EAP type
#
$(foreach TEST,$(addprefix test., $(subst _,-,$(EAP_TESTS))),$(eval $(call RADIUSD_SERVICE,servers,$(OUTPUT)/$(TEST)))$(eval $(call ADD_TEST_EAP_OUTPUT,$(TEST))))

#  Reset
TEST := test.eap

#
#  Separate the dependencies here just to keep a bit clear.
#
test.eap.check: $(OUTPUT) $(GENERATED_CERT_FILES)

EAPOL_CMD = \
	$(EAPOL_TEST) \
	-t $(EAPOL_TEST_TIMEOUT) \
	-c $(call SHELL_QUOTE,$<) \
	-p $(TEST_PORT) \
	-s $(SECRET) \
	$(KEY) \
	$(EAPOL_TEST_OPTS)

#
#  The `tls-big-client-cert` test needs a client certificate of more than
#  65000 octets.  Because `big_client_cert.sh` signs the certificate with the
#  test certificate authority (CA), the CA files must exist before the script
#  runs.
#
$(OUTPUT)/big_client_cert/client.pem: $(DIR)/big_client_cert.sh | $(GENERATED_CERT_FILES)
	${Q}$< $(dir $@)

$(OUTPUT)/tls-big-client-cert.ok: $(OUTPUT)/big_client_cert/client.pem
$(OUTPUT)/tls-v13-big-client-cert.ok: $(OUTPUT)/big_client_cert/client.pem

#
#  The `tls-bmp-common-name` test needs a client certificate whose Common
#  Name is a BMPString.  `bmp_client_cert.sh` also signs the certificate with
#  the test CA.
#
$(OUTPUT)/bmp_client_cert/client.pem: $(DIR)/bmp_client_cert.sh | $(GENERATED_CERT_FILES)
	${Q}$< $(dir $@)

$(OUTPUT)/tls-bmp-common-name.ok: $(OUTPUT)/bmp_client_cert/client.pem

#
#  Run EAP tests.
#
#  A test conf whose filename starts with `fail-` is a negative scenario:
#  eapol_test is expected NOT to complete authentication, but the server
#  must remain alive. radiusd_stop will fail the build if the daemon
#  died, which is what catches the actual regression.
#
#  We don't depend on server build artifacts when we are executing from the post-install test environment
#
$(OUTPUT)/%.ok: $(DIR)/%.conf $(if $(POST_INSTALL_MAKEFILE_ARG),,$(BUILD_DIR)/lib/libfreeradius-server.la $(BUILD_DIR)/lib/libfreeradius-util.la) | $(GENERATED_CERT_FILES)
	$(eval EAPOL_TEST_LOG := $(patsubst %.ok,%.log,$@))
	$(eval METHOD := $(notdir $(subst _,-,$(patsubst %.conf,%,$<))))
	$(eval KEY := $(shell grep key_mgmt=NONE $< | sed 's/key_mgmt=NONE/-n/'))
	$(eval EAPOL_TEST_OPTS := $(shell grep "EAPOL_TEST_OPTS:" $< | cut -f2 -d ':'))
	$(eval EAPOL_TEST_EXPECT := $(shell grep "EAPOL_TEST_EXPECT:" $< | head -1 | sed 's/.*EAPOL_TEST_EXPECT: *//'))
	$(eval EAPOL_TEST_CLIENT := $(shell grep "EAPOL_TEST_CLIENT:" $< | head -1 | sed 's/.*EAPOL_TEST_CLIENT: *//'))
	$(eval RADIUS_LOG := $(dir $@)/test.$(METHOD)/radiusd.log)
	$(eval TEST_PORT := $($(METHOD)_port))
	$(eval EXPECT_FAIL := $(if $(filter fail-%,$(METHOD)),yes,))
	$(eval EAPOL_TEST_RUN := $(if $(EAPOL_TEST_CLIENT),$(EAPOL_PYTHON) $(dir $<)$(EAPOL_TEST_CLIENT) $(TEST_PORT) $(SECRET) $(RADIUS_LOG),$(EAPOL_CMD)))
	@echo "EAPOL-TEST $(METHOD)$(if $(EXPECT_FAIL), (expect-fail),)"
	${Q}$(MAKE) $(POST_INSTALL_MAKEFILE_ARG) --no-print-directory test.$(METHOD).radiusd_kill
	${Q}$(MAKE) $(POST_INSTALL_MAKEFILE_ARG) --no-print-directory test.$(METHOD).radiusd_start $(POST_INSTALL_RADIUSD_BIN_ARG)
	${Q}$(EAPOL_TEST_RUN) > $(EAPOL_TEST_LOG) 2>&1; rc=$$?; \
	if [ -z "$(EXPECT_FAIL)" ] && [ $$rc -ne 0 ]; then \
		failed=1; reason="the client exited $$rc, expected success"; \
	elif [ -n "$(EXPECT_FAIL)" ] && [ $$rc -eq 0 ]; then \
		failed=1; reason="the client exited 0, expected non-zero (test marked expect-fail)"; \
	elif [ -n "$(EAPOL_TEST_EXPECT)" ] && ! grep -q -- "$(EAPOL_TEST_EXPECT)" "$(EAPOL_TEST_LOG)"; then \
		failed=1; reason="expected '$(EAPOL_TEST_EXPECT)' in the supplicant log"; \
	else \
		failed=0; \
	fi; \
	if [ $$failed -eq 1 ]; then \
		echo "$$reason"; \
		echo "Last entries in supplicant log ($(EAPOL_TEST_LOG)):"; \
		tail -n 40 "$(EAPOL_TEST_LOG)"; \
		echo "--------------------------------------------------"; \
		echo "Last entries in server log ($(RADIUS_LOG)):"; \
		tail -n 500 "$(RADIUS_LOG)"; \
		echo "--------------------------------------------------"; \
		echo "# radiusd"; \
		echo $(call SHELL_QUOTE,$(RADIUSD_CMD.test.$(METHOD))); \
		echo "# client"; \
		echo $(call SHELL_QUOTE,$(EAPOL_TEST_RUN)); \
		echo "# server log is in $(RADIUS_LOG)"; \
		rm -f $(BUILD_DIR)/tests/test.eap; \
		$(MAKE) $(POST_INSTALL_MAKEFILE_ARG) --no-print-directory test.$(METHOD).radiusd_kill; \
		exit 1; \
	fi
	${Q}$(MAKE) $(POST_INSTALL_MAKEFILE_ARG) --no-print-directory test.$(METHOD).radiusd_stop
	${Q}touch $@

$(TEST): $(EAPOL_OK_FILES)
	@touch $(BUILD_DIR)/tests/$@

$(TEST).help:
	@echo make $(TEST_EAP_HELP)

else
$(BUILD_DIR)/tests/eapol_test:
	@mkdir -p $@

$(TEST):
	@echo "eapol_test build previously failed, skipping... retry with: $(MAKE) clean.$@ && $(MAKE) $@"

.PHONY: clean.test.eap
clean.test.eap:
	${Q}rm -f $(BUILD_DIR)/tests/eapol_test
endif
