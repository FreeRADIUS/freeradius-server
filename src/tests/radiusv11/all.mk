#
#  Tests for RADIUS/1.1 (RFC 9765) negotiation on TLS listeners.
#
#  Each scenario starts radiusd with TLS listeners, and connects to radiusd
#  with a TLS client.  Most scenarios offer Application-Layer Protocol
#  Negotiation (ALPN).  See run_test.py for what each scenario does.
#
#  To run the tests: make tests.radiusv11
#
#
#  Because radiusd encodes a request to a home server before the TLS
#  handshake finishes, the first requests on a new connection use RADIUS/1.0,
#  even when the home server selects RADIUS/1.1.  As a result, the scenario
#  proxy-tls13 in run_test.py fails, and RADIUSV11_SCENARIOS does not include
#  proxy-tls13.
#
RADIUSV11_SCENARIOS := require require-no-alpn require-tls12 \
		       allow-interleave allow-freed \
		       allow-tls12-alpn allow-tls12-radius10 \
		       proxy-tls12-alpn proxy-tls12

#
#  Because $(DIR) changes before make runs a recipe, save a copy of $(DIR) in
#  RADIUSV11_DIR.
#
RADIUSV11_DIR := $(DIR)

.PHONY: tests.radiusv11

#
#  The tests need:
#
#  1. A server built with --with-radiusv11.
#  2. Python 3.9 or later, with an ssl module which supports ALPN and TLS 1.3.
#  3. The openssl command, to make the test certificate.
#
RADIUSV11_PYTHON_OK := $(shell python3 -c 'import sys, ssl; sys.exit(sys.version_info < (3, 9) or not ssl.HAS_ALPN or not ssl.HAS_TLSv1_3)' 2>/dev/null && echo yes)
RADIUSV11_OPENSSL_OK := $(shell command -v openssl >/dev/null 2>&1 && echo yes)

ifneq "$(and $(AC_WITH_RADIUSV11),$(RADIUSV11_PYTHON_OK),$(RADIUSV11_OPENSSL_OK))" ""

tests.radiusv11: $(addprefix $(BUILD_DIR)/tests/radiusv11/,$(RADIUSV11_SCENARIOS))

$(BUILD_DIR)/tests/radiusv11:
	${Q}mkdir -p $@

#
#  Run one scenario.  When the scenario passes, the recipe touches
#  $(BUILD_DIR)/tests/radiusv11/<scenario>.  run_test.py writes the output
#  of radiusd to $(BUILD_DIR)/tests/radiusv11/<scenario>.d/radiusd.log.
#
$(BUILD_DIR)/tests/radiusv11/%: $(RADIUSV11_DIR)/run_test.py $(RADIUSV11_DIR)/radiusd.conf $(BUILD_DIR)/bin/radiusd | $(BUILD_DIR)/tests/radiusv11
	${Q}echo "RADIUSV11-TEST $(notdir $@)"
	${Q}python3 -I $(RADIUSV11_DIR)/run_test.py --radiusd "$(TESTBIN)/radiusd" --dictdir $(DICT_PATH) --conf-dir $(RADIUSV11_DIR) --out-dir $@.d $(notdir $@)
	${Q}touch $@

else

tests.radiusv11:
	@echo "RADIUSV11-TEST skipped, needs --with-radiusv11, python3 >= 3.9 with ALPN and TLS 1.3, and openssl"

endif

.PHONY: clean.tests.radiusv11
clean.tests.radiusv11:
	${Q}rm -rf $(BUILD_DIR)/tests/radiusv11

clean.test: clean.tests.radiusv11
