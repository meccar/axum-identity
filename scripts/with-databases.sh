#!/bin/sh
# Runs a command with a new PostgreSQL and MySQL server in Docker, and removes both afterwards:
#   scripts/with-databases.sh make test-databases
# Docker downloads the images if they are missing. For another Docker context, such as Colima,
# set DOCKER_CONTEXT.
set -eu

# Names of our own, so that a server is found again even if this is stopped while it starts
postgres=axum-identity-test-$$-postgres
mysql=axum-identity-test-$$-mysql
stop() {
	for container in "$postgres" "$mysql"; do
		docker kill "$container" >/dev/null 2>&1 || true
	done
}
trap stop EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

# --rm removes the container and its data once it ends.
docker run -d --rm --name "$postgres" -e POSTGRES_PASSWORD=test -p 127.0.0.1::5432 postgres:17 >/dev/null
docker run -d --rm --name "$mysql" -e MYSQL_ROOT_PASSWORD=test -p 127.0.0.1::3306 mysql:8.4 >/dev/null

# Over TCP, because both images first run a temporary server that only listens on a socket
wait_for() {
	name=$1
	shift
	tries=0
	until docker exec "$@" >/dev/null 2>&1; do
		tries=$((tries + 1))
		if [ "$tries" -ge 90 ]; then
			echo "$name did not start" >&2
			exit 1
		fi
		sleep 1
	done
}
wait_for PostgreSQL "$postgres" pg_isready -h 127.0.0.1 -U postgres
wait_for MySQL "$mysql" mysqladmin ping -h 127.0.0.1 -ptest

port() {
	docker port "$1" "$2" | head -n 1 | sed 's/.*://'
}
TEST_POSTGRES_URL="postgres://postgres:test@127.0.0.1:$(port "$postgres" 5432)/postgres"
TEST_MYSQL_URL="mysql://root:test@127.0.0.1:$(port "$mysql" 3306)/mysql"
REQUIRE_DB_TESTS=1
export TEST_POSTGRES_URL TEST_MYSQL_URL REQUIRE_DB_TESTS

"$@"
