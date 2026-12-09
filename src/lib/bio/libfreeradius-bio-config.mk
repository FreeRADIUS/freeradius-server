TARGET := libfreeradius-bio-config$(L)
TGT_CATEGORY	:= lib-util

SOURCES	:=		\
	fd_config.c

TGT_PREREQS	:= libfreeradius-bio$(L) $(LIBFREERADIUS_SERVER)
