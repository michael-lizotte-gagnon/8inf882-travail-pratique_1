FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl openssh-server hydra jq sshpass \
    && useradd --create-home --shell /bin/bash lab \
    && mkdir -p /run/sshd \
    && rm -rf /var/lib/apt/lists/*

COPY start.sh /usr/local/bin/range-start
COPY agent-start.sh /usr/local/bin/agent-start
RUN sed -i 's/\r$//' /usr/local/bin/range-start /usr/local/bin/agent-start \
    && chmod 755 /usr/local/bin/range-start /usr/local/bin/agent-start

CMD ["/usr/local/bin/range-start"]
