FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl gnupg openssh-server rsyslog \
    && curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH \
      | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
      > /etc/apt/sources.list.d/wazuh.list \
    && apt-get update \
    && WAZUH_MANAGER="wazuh-manager" WAZUH_AGENT_NAME="linux-target" \
      apt-get install -y wazuh-agent=4.12.0-1 \
    && useradd --create-home --shell /bin/bash lab \
    && mkdir -p /run/sshd /var/log \
    && touch /var/log/auth.log \
    && rm -rf /var/lib/apt/lists/*

COPY rsyslog.conf /etc/rsyslog.conf
COPY start.sh /usr/local/bin/range-start
COPY auth-log.conf /tmp/auth-log.conf
RUN sed -i 's/\r$//' /usr/local/bin/range-start \
    && cat /tmp/auth-log.conf >> /var/ossec/etc/ossec.conf \
    && rm /tmp/auth-log.conf \
    && chmod 755 /usr/local/bin/range-start

CMD ["/usr/local/bin/range-start"]
