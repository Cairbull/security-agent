#!/bin/sh
set -eu

umask 0077

SECRET_FILE=/run/secrets/security-agent.env

fail() {
    printf '%s\n' "security-agent entrypoint: $*" >&2
    exit 1
}

if [ ! -e "$SECRET_FILE" ] && [ ! -L "$SECRET_FILE" ]; then
    fail "required secret file $SECRET_FILE is missing"
fi
if [ -L "$SECRET_FILE" ]; then
    fail "required secret file $SECRET_FILE is a symbolic link, not a regular file"
fi
if [ -d "$SECRET_FILE" ]; then
    fail "required secret file $SECRET_FILE is a directory, not a regular file"
fi
if [ ! -f "$SECRET_FILE" ]; then
    fail "required secret file $SECRET_FILE is not a regular file"
fi
if [ ! -r "$SECRET_FILE" ]; then
    fail "required secret file $SECRET_FILE is not readable by the container user"
fi

validate_secret_file() {
    line_number=0
    seen_keys=":"
    while IFS= read -r line || [ -n "$line" ]; do
        line_number=$((line_number + 1))

        case "$line" in
            *[![:space:]]*) ;;
            *) continue ;;
        esac

        trimmed=${line#"${line%%[![:space:]]*}"}
        case "$trimmed" in
            '#'*) continue ;;
        esac

        case "$line" in
            *=*) ;;
            *)
                fail "malformed entry at line $line_number in $SECRET_FILE: expected KEY=VALUE"
            ;;
        esac

        name=${line%%=*}
        case "$name" in
            ''|[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_]*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_]*)
                fail "invalid variable name at line $line_number in $SECRET_FILE"
            ;;
        esac

        case "$seen_keys" in
            *":$name:"*)
                fail "duplicate key at line $line_number in $SECRET_FILE"
            ;;
        esac
        seen_keys="${seen_keys}${name}:"
    done < "$SECRET_FILE"
}

load_and_exec() {
    set -- security-agent "$@"
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in
            *[![:space:]]*) ;;
            *) continue ;;
        esac

        trimmed=${line#"${line%%[![:space:]]*}"}
        case "$trimmed" in
            '#'*) continue ;;
        esac

        set -- "$line" "$@"
    done < "$SECRET_FILE"
    exec /usr/bin/env "$@"
}

validate_secret_file
load_and_exec "$@"
