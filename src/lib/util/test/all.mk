SUBMAKEFILES := \
	base_16_32_64_tests.mk \
	bignum_tests.mk \
	calc_tests.mk \
	dbuff_tests.mk \
	dcursor_tests.mk \
	dcursor_typed_tests.mk \
	dlist_tests.mk \
	dns_tests.mk \
	edit_tests.mk \
	event_tests.mk \
	fifo_tests.mk \
	hash_tests.mk \
	heap_tests.mk \
	hmac_tests.mk \
	inet_tests.mk \
	internal_encode_tests.mk \
	lst_tests.mk \
	minmax_heap_tests.mk \
	misc_tests.mk \
	pair_legacy_tests.mk \
	pair_list_perf_test.mk \
	pair_nested_tests.mk \
	pair_tests.mk \
	pair_tokenize_tests.mk \
	rbmonkey.mk \
	rb_tests.mk \
	retry_tests.mk \
	sbuff_tests.mk \
	size_tests.mk \
	slab_tests.mk \
	socket_tests.mk \
	strerror_tests.mk \
	time_tests.mk \
	timer_tests.mk  \
	token_tests.mk  \
	trie_tests.mk \
	uint128_tests.mk \
	value_tests.mk

ifeq "$(TALLOC_EXTENSION_LIBS)" ""
SUBMAKEFILES += talloc_tests.mk
endif
