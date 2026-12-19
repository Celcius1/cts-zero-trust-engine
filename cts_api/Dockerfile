# ==============================================================================
# CTS ZERO TRUST ENGINE (ZTE) - C++20 mTLS MULTI-STAGE CONTAINER BUILD
# Copyright (C) 2026 Cel-Tech-Serv Pty Ltd (https://celtechserv.com)
# License: GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)
# ==============================================================================
FROM ubuntu:24.04 AS builder
ENV DEBIAN_FRONTEND=noninteractive

# Install compiler toolchain and C/C++ dependencies (excluding Ubuntu's C++17 libpqxx-dev)
RUN sed -i 's|http://archive.ubuntu.com/ubuntu/|http://au.archive.ubuntu.com/ubuntu/|g' /etc/apt/sources.list.d/ubuntu.sources && \
    apt-get update && \
    apt-get install -y --no-install-recommends \
        cmake \
        curl \
        g++ \
        make \
        pkg-config \
        python3 \
        libssl-dev \
        libpq-dev \
        libsodium-dev \
        libpoco-dev \
        ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Compile libpqxx 7.8.1 statically with C++20 so std::source_location ABI symbols
# match cts_api. Cached in its own Docker layer ahead of COPY src/ and plugins/.
RUN curl -fsSL https://github.com/jtv/libpqxx/archive/refs/tags/7.8.1.tar.gz -o /tmp/libpqxx.tar.gz && \
    tar -xzf /tmp/libpqxx.tar.gz -C /tmp && \
    cmake -S /tmp/libpqxx-7.8.1 -B /tmp/libpqxx-build \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_CXX_STANDARD=20 \
        -DCMAKE_CXX_STANDARD_REQUIRED=ON \
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
        -DBUILD_SHARED_LIBS=OFF \
        -DBUILD_DOC=OFF \
        -DSKIP_BUILD_TEST=ON \
        -DCMAKE_INSTALL_PREFIX=/usr/local && \
    cmake --build /tmp/libpqxx-build -j"$(nproc)" && \
    cmake --install /tmp/libpqxx-build && \
    rm -rf /tmp/libpqxx*

WORKDIR /build_env
COPY cts_api/CMakeLists.txt ./cts_api/CMakeLists.txt
COPY cts_api/src/ ./cts_api/src/
COPY cts_api/public/ ./cts_api/public/
COPY plugins/ ./plugins/

RUN cmake -S cts_api -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/stage && \
    cmake --build build -j"$(nproc)" && \
    cmake --install build

# ------------------------------------------------------------------------------
# STAGE 2: HARDENED MINIMAL RUNTIME IMAGE
# ------------------------------------------------------------------------------
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive

LABEL org.opencontainers.image.title="CTS Zero Trust Engine" \
      org.opencontainers.image.vendor="Cel-Tech-Serv Pty Ltd" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"

RUN sed -i 's|http://archive.ubuntu.com/ubuntu/|http://au.archive.ubuntu.com/ubuntu/|g' /etc/apt/sources.list.d/ubuntu.sources && \
    apt-get update && \
    apt-get install -y --no-install-recommends \
        libssl3t64 \
        libpq5 \
        libsodium23 \
        libpoconetssl80t64 \
        libpoconet80t64 \
        libpococrypto80t64 \
        libpocofoundation80t64 \
        libpocoutil80t64 \
        ca-certificates \
        tzdata && \
    rm -rf /var/lib/apt/lists/* && \
    mkdir -p /app/public /data/config /data/avatars /data/pki /run/cts_app_ipc && \
    chmod 0700 /data/pki

WORKDIR /app
COPY --from=builder /stage/bin/cts_api /app/cts_api
COPY --from=builder /stage/share/cts_api/public/ /app/public/

EXPOSE 8088 8443
CMD ["/app/cts_api"]