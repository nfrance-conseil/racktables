#!/bin/sh
# Create .env from .env.example, with random passwords.
set -eu
cd "$(dirname "$0")/.."
if [ -e .env ]; then
	echo ".env already exists" >&2
	exit 1
fi
random() { head -c 24 /dev/urandom | base64 | tr -d '/+=\n'; }
admin_password=$(random)
(umask 0077; sed -e "s/^RT_DB_PASSWORD=\$/RT_DB_PASSWORD=$(random)/" \
	-e "s/^RT_ADMIN_PASSWORD=\$/RT_ADMIN_PASSWORD=$admin_password/" \
	.env.example > .env)
echo "created .env, administrator password: $admin_password"
