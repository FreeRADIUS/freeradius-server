#
#  Get the test files.
#
TRIE_FILES := $(subst $(DIR)/,,$(wildcard $(DIR)/*.txt))

#
#  Create the output directory
#
.PHONY: $(BUILD_DIR)/tests/trie
$(BUILD_DIR)/tests/trie:
	${Q}mkdir -p $@

TRIE_CMD = \
	$(TEST_BIN)/trie \
	$(call SHELL_QUOTE,$<)

#
#  Run the trie test binary on one file of commands.
#
define TRIE_TEST_RUN
	@echo TRIE-TEST $(notdir $@)
	${Q}if ! $(TRIE_CMD) > "$@.log" 2>&1; then \
		cat "$@.log"; \
		echo "# $@.log"; \
		echo $(call SHELL_QUOTE,$(TRIE_CMD)); \
		exit 1; \
	fi
	${Q}touch $@
endef

$(BUILD_DIR)/tests/trie/trie-%: $(DIR)/% $(TEST_BIN_DIR)/trie | $(BUILD_DIR)/tests/trie
	$(TRIE_TEST_RUN)

#
#  One file of commands is not in the source tree.  trie_random writes the
#  file from a seed, and the same seed always writes the same file.
#
#  A local build uses one fixed seed, so that a local run repeats.  A CI
#  run uses the id of the run, so that each CI run tests a different
#  sequence of commands.
#
#  The seed is part of the file name.  A different seed is therefore a
#  different target, and make writes the new file.  To repeat the sequence
#  of a CI run which failed:
#
#	make test.trie TRIE_TEST_SEED=<seed>
#
TRIE_TEST_SEED ?= $(or $(GITHUB_RUN_ID),1)
TRIE_RANDOM_FILE := random-$(TRIE_TEST_SEED).txt

$(BUILD_DIR)/tests/trie/$(TRIE_RANDOM_FILE): $(TEST_BIN_DIR)/trie_random | $(BUILD_DIR)/tests/trie
	@echo TRIE-RANDOM $(notdir $@)
	${Q}$(TEST_BIN)/trie_random $(TRIE_TEST_SEED) > $@

$(BUILD_DIR)/tests/trie/trie-$(TRIE_RANDOM_FILE): $(BUILD_DIR)/tests/trie/$(TRIE_RANDOM_FILE) $(TEST_BIN_DIR)/trie | $(BUILD_DIR)/tests/trie
	$(TRIE_TEST_RUN)

#
#  Get all of the unit test output files
#
TEST.TRIE_FILES := $(addprefix $(BUILD_DIR)/tests/trie/trie-,$(TRIE_FILES))
TEST.TRIE_FILES += $(BUILD_DIR)/tests/trie/trie-$(TRIE_RANDOM_FILE)

#
#  Depend on the output files, and create the directory first.
#
test.trie: $(TEST.TRIE_FILES)

$(TEST.TRIE_FILES): $(TEST.UNIT_FILES)

.PHONY: clean.test.trie
clean.test.trie:
	${Q}rm -rf $(BUILD_DIR)/tests/trie/

clean.test: clean.test.trie
