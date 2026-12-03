#!/bin/sh
# pgjdbc, the driver of DBeaver, DataGrip and every JVM application.
set -eu
version="${E2E_PGJDBC_VERSION:-42.7.15}"
curl -fsSL --retry 6 --retry-delay 5 -o /tmp/postgresql.jar \
  "https://repo1.maven.org/maven2/org/postgresql/postgresql/$version/postgresql-$version.jar"
exec java -cp /tmp/postgresql.jar /clients/pgjdbc/Client.java
