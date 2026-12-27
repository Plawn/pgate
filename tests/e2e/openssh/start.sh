#!/bin/sh
set -eu
printf '%s\n' "${PYLE_TEST_CA:?}" >/etc/ssh/test-ca.pub
ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/test-host
socat TCP-LISTEN:23456,bind=127.0.0.1,reuseaddr,fork EXEC:/bin/cat &
exec /usr/sbin/sshd -D -e -f /dev/null -h /etc/ssh/test-host \
  -o TrustedUserCAKeys=/etc/ssh/test-ca.pub -o AuthorizedKeysFile=none \
  -o AllowUsers=ubuntu -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no \
  -o AuthenticationMethods=publickey -o PermitOpen=127.0.0.1:23456
