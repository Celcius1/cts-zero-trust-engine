# ==============================================================================
# CTS ZERO TRUST ENGINE - PRIVILEGE-SEPARATED WIREGUARD GUARDIAN IMAGE
# Copyright (C) 2026 Cel-Tech-Serv Pty Ltd (https://celtechserv.com)
# License: GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)
# ==============================================================================

FROM alpine:3.20 AS guardian_builder

RUN apk add --no-cache \
        g++ \
        linux-headers \
        nlohmann-json

WORKDIR /src
COPY cts_wg_guardian.cpp ./

RUN g++ -std=c++20 -O2 -static \
        -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion \
        cts_wg_guardian.cpp -o cts_wg_guardian

# ------------------------------------------------------------------------------
# RUNTIME STAGE: Official LinuxServer WireGuard + Static C++20 Socket Guardian
# ------------------------------------------------------------------------------
FROM lscr.io/linuxserver/wireguard:latest

LABEL org.opencontainers.image.title="CTS WireGuard Socket Guardian" \
      org.opencontainers.image.vendor="Cel-Tech-Serv Pty Ltd" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"

COPY --from=guardian_builder /src/cts_wg_guardian /usr/bin/cts_wg_guardian
COPY cts-wg-guardian /custom-services.d/cts-wg-guardian

RUN chown root:root /usr/bin/cts_wg_guardian /custom-services.d/cts-wg-guardian && \
    chmod 0755 /usr/bin/cts_wg_guardian /custom-services.d/cts-wg-guardian && \
    mkdir -p /run/cts_vpn_ipc