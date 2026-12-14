# Lab-only attacker: hydra against the lab target on the private compose network.
FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends hydra && rm -rf /var/lib/apt/lists/*
COPY passwords.txt /passwords.txt
