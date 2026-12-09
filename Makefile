#
# Top-level convenience targets. The server sources and the per-platform
# makefiles live in server/, the DOS client in client/.
#
#   make          build the Linux daemon (server/ethersrv)
#   make test     build and run the regression suite (needs gcc + libpcap-dev)
#   make clean
#
all:
	$(MAKE) -C server

test:
	sh tests/run.sh

clean:
	$(MAKE) -C server clean

.PHONY: all test clean
