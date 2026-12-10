#
#  The bio functions for RADIUS.  proto_bio loads this library by name, so that libfreeradius-radius
#  does not need the server library.
#
TARGET		:= libfreeradius-radius-bio$(L)
TGT_CATEGORY	:= lib-protocol

SOURCES		:= bio.c bio_conf.c

TGT_PREREQS	:= libfreeradius-radius$(L) libfreeradius-bio$(L) $(LIBFREERADIUS_SERVER) $(LIBFREERADIUS_UTIL)
