# Lab-only Linux target: sshd + rsyslog, auth logs written to a shared volume.
FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server rsyslog \
    && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd /shared
# Minimal rsyslog: read /dev/log, write auth messages to the shared volume.
RUN printf 'module(load="imuxsock")\nauth,authpriv.* /shared/auth.log\n' > /etc/rsyslog.conf
# Lab user with a deliberately weak password: ONLY reachable on 127.0.0.1:2222.
RUN useradd -m -s /bin/bash labuser && echo 'labuser:lab-password' | chpasswd
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 22
CMD ["/entrypoint.sh"]
