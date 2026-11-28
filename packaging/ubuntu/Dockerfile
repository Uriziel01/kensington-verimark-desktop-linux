FROM ubuntu:26.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      gcc g++ pkg-config meson ninja-build \
      libglib2.0-dev libgusb-dev libssl-dev systemd-dev \
    && rm -rf /var/lib/apt/lists/*
