# Sources of pmdfuzz-worker, included by the top-level Makefile.
#
# cov.c defines the two sanitizer coverage callbacks. It is always compiled
# and linked (the instrumented DPDK libraries call them), but it must never
# be compiled with -fsanitize-coverage itself: give it its own rule without
# that flag, or rely on the fact that LLVM leaves functions named
# __sanitizer_cov_* uninstrumented and keep the rest of the file free of
# calls made from inside those callbacks.

WORKER_SRCS := \
	agent/worker/main.c \
	agent/worker/port.c \
	agent/worker/builder.c \
	agent/worker/txrx.c \
	agent/worker/ops.c \
	agent/worker/checks.c \
	agent/worker/cov.c

# The worker calls experimental DPDK entry points (queue off state, read
# clock, UDP tunnel ports, mbuf dynfields).
WORKER_CFLAGS += -DALLOW_EXPERIMENTAL_API
