#!/bin/sh
set -eu

umask 0077

if [ -r /run/secrets/security-agent.env ]; then
    set -a
    . /run/secrets/security-agent.env
    set +a
fi

exec security-agent "$@"