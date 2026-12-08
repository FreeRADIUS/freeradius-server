#
#	Tests against RFC4533 implementing LDAP directories
#

#
#	Test name
#
TEST := test.ldap_sync/rfc4533
FILES := $(subst $(DIR)/,,$(wildcard $(DIR)/*.ldif))
TEST_COUNT := $(words $(FILES))

$(eval $(call TEST_BOOTSTRAP))

#
#	Generic rules to start /stop the radius service
#
include src/tests/radiusd.mk
$(eval $(call RADIUSD_SERVICE,radiusd,$(OUTPUT)))

$(TEST).trigger_clear:
	${Q}rm -f $(BUILD_DIR)/tests/ldap_sync/rfc4533/sync_started

#
#  The server writes sync_started once the sync is running, so the clear has to
#  finish before the server starts.  Naming the two side by side on a test
#  output does not order them, because make builds the order-only prerequisites
#  of one target at the same time under "make -j".
#
$(OUTPUT)/radiusd.pid: | $(TEST).trigger_clear

LDAP_SYNC_RFC4533_CMD = \
	ldapmodify \
	$(ARGV) \
	-f $(call SHELL_QUOTE,$<)

$(OUTPUT)/%: $(DIR)/% | $(TEST).trigger_clear $(TEST).radiusd_kill $(TEST).radiusd_start
	$(eval TARGET   := $(notdir $<))
	$(eval EXPECTED := $(patsubst %.ldif,%.out,$<))
	$(eval FOUND    := $(patsubst %.ldif,%.out,$@))
	$(eval ARGV     := $(shell grep "#.*ARGV:" $< | cut -f2 -d ':'))
	$(eval OUT_DIR  := $(BUILD_DIR)/tests/ldap_sync/rfc4533)
	$(eval OUT      := $(shell grep "#.*OUT:" $< | cut -f2 -d ':'))

	${Q}echo "LDAPSYNC-TEST rfc4533 $(TARGET)"
	${Q}[ -f $(dir $@)/radiusd.pid ] || exit 1
	${Q}rm -f $(OUT_DIR)/$(OUT).out $(OUT_DIR)/$(OUT).done

#	Wait for the sync to start before applying changes
	${Q}i=0; while [ $$i -lt 100 ] ; \
		do if [ -e $(OUT_DIR)/sync_started ];	\
		then					\
		break;					\
		fi;					\
		sleep .1;				\
		i=$$((i+1));				\
	done ;

	${Q}$(LDAP_SYNC_RFC4533_CMD) > /dev/null

#	The server writes the output file with one write per line, and then touches the .done file.
#	Wait up to 5 seconds for the .done file, so that the output file is complete.
	${Q}i=0; while [ $$i -lt 50 ] ; \
		do if [ -e $(OUT_DIR)/$(OUT).done ] ;	\
		then					\
		break;					\
		fi;					\
		sleep .1;				\
		i=$$((i+1));				\
	done ;
	${Q}if [ ! -e $(OUT_DIR)/$(OUT).done ] || [ ! -e $(OUT_DIR)/$(OUT).out ] ; then	\
		$(MAKE) --no-print-directory test.ldap_sync/rfc4533.radiusd_kill; \
		cat $(OUT_DIR)/radiusd.log;					\
		echo "LDAP_SYNC FAILED $(TARGET) - expected output file not produced";	\
		echo "# radiusd"; \
		echo $(call SHELL_QUOTE,$(RADIUSD_CMD.test.ldap_sync/rfc4533)); \
		echo "# ldapmodify"; \
		echo $(call SHELL_QUOTE,$(LDAP_SYNC_RFC4533_CMD)); \
		rm -rf $(BUILD_DIR)/tests/test.ldap_sync/rfc4533;		\
		exit 1;								\
	fi
	${Q}mv $(OUT_DIR)/$(OUT).out $(FOUND)
	${Q}rm -f $(OUT_DIR)/$(OUT).done
	${Q}if [ -e "$(EXPECTED)" ] && ! cmp -s $(FOUND) $(EXPECTED); then	\
		$(MAKE) --no-print-directory test.ldap_sync/rfc4533.radiusd_kill; \
		cat $(OUT_DIR)/radiusd.log;					\
		echo "LDAP_SYNC FAILED $(TARGET)";				\
		echo "# diff $(EXPECTED) $(FOUND)";				\
		diff $(EXPECTED) $(FOUND) || true;				\
		echo "# radiusd"; \
		echo $(call SHELL_QUOTE,$(RADIUSD_CMD.test.ldap_sync/rfc4533)); \
		echo "# ldapmodify"; \
		echo $(call SHELL_QUOTE,$(LDAP_SYNC_RFC4533_CMD)); \
		rm -rf $(BUILD_DIR)/tests/test.ldap_sync/rfc4533;		\
		exit 1;								\
	fi
	${Q}touch $@

$(TEST):
	$(eval OUT_DIR  := $(BUILD_DIR)/tests/ldap_sync/rfc4533)
	${Q}$(MAKE) --no-print-directory $@.radiusd_stop

#
#	Once all the individual tests are run, there should be cookies in the cookie log.
#	The site config has been set to write a cookie after each 2 changes - so the number
#	of cookies should be at least the number of tests / 2 since OpenLDAP sends a cookie
#	with each search result.
#	Since the tests open two searches, and each receives the cookeis, it can be more than
#	number of tests / 2.
#
	${Q}echo "LDAPSYNC-TEST rfc4533 cookie"
	${Q}if [ ! -e $(OUT_DIR)/cookielog.out ]; then		\
		echo "LDAP_SYNC FAILED $@ - no cookie stored";	\
		exit 1;						\
	fi
	${Q}if [ `grep -v -P 'Cookie = rid=\d{3},csn=\d{14}\.\d{6}Z#\d{6}#\d{3}#\d{6}' $(OUT_DIR)/cookielog.out | wc -l` -ne 0 ]; then	\
		echo "LDAP_SYNC FAILED $@ - invalid cookie stored";	\
		rm -f $(BUILD_DIR)/tests/test.ldap_sync/rfc4533;	\
		$(MAKE) --no-print-direcotry test.ldap_sync/rfc4533.radiusd_kill; \
		exit 1;							\
	fi
	${Q}if [ "`cat $(OUT_DIR)/cookielog.out | wc -l`" -lt "`expr $(TEST_COUNT) / 2`" ]; then \
		echo "LDAP_SYNC_FAILED $@ - insufficient cookies stored";	\
		exit 1;								\
	fi

	@touch $(BUILD_DIR)/tests/$@
