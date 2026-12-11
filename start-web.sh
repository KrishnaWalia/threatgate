#!/usr/bin/env bash
exec bash "$(dirname "$0")/backend/start-web.sh" "$@"
