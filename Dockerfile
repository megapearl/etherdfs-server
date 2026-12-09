# Build stage: the toolchain stays out of the runtime image.
FROM alpine:latest AS build
RUN apk add --no-cache gcc make musl-dev linux-headers libpcap-dev
COPY server/ /src/
ARG APP_VERSION=
RUN make -C /src ${APP_VERSION:+VERSION="$APP_VERSION"}

FROM alpine:latest
RUN apk add --no-cache libpcap
COPY --from=build /src/ethersrv /usr/local/bin/ethersrv
COPY --chmod=755 docker/entrypoint.sh /usr/local/bin/entrypoint.sh
VOLUME /data
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
