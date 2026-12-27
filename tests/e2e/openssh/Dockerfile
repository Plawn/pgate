FROM alpine:3.20
RUN apk add --no-cache openssh-server openssh-keygen openssh-client-default socat git rsync \
    && adduser -D ubuntu && passwd -d ubuntu && mkdir -p /run/sshd
COPY start.sh /start.sh
ENTRYPOINT ["/bin/sh", "/start.sh"]
