# detonator analysis sandbox
# Build from the repo root:  docker build -f sandbox/Dockerfile -t detonator-sandbox .
#
# Stage 1 statically compiles the ptrace monitor. Stage 2 is a minimal glibc
# userland (so ordinary dynamically-linked Linux samples run) with the monitor
# and an unprivileged user. The container is meant to be run disposable:
#   --rm --network none --read-only --cap-drop ALL --cap-add SYS_PTRACE
#   --security-opt no-new-privileges --pids-limit 128 --memory 512m

FROM gcc:13 AS build
COPY monitor/monitor.c /build/monitor.c
RUN cc -O2 -Wall -Wextra -static -o /build/monitor /build/monitor.c

FROM debian:stable-slim
# a few common tools so realistic samples have something to touch (all read-only)
RUN useradd -r -u 1000 -m -d /home/sandbox sandbox
COPY --from=build /build/monitor /usr/local/bin/monitor
USER sandbox
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/monitor"]
