#!/bin/sh
# Copyright 2026 The Trustcore Authors
# SPDX-License-Identifier: Apache-2.0
#
# What the container image runs.
#
#   try                      play a whole session in a throwaway directory
#   trustcore-broker ...     the service, or a command to it
#   trustcore-verify ...     the verifier
#   trustcore-witness ...    the witness
#   serve, status, grant, pending, approve, decline, end, receipt, init, mcp-stdio
#                            short for "trustcore-broker <that>"
set -eu

case "${1:-try}" in
  try)
    exec env TRUSTCORE_PREBUILT=1 sh /usr/local/share/trustcore/try.sh
    ;;
  serve|status|grant|pending|approve|decline|end|receipt|init|mcp-stdio)
    exec trustcore-broker "$@"
    ;;
  verify)
    shift
    exec trustcore-verify "$@"
    ;;
  help|-h|--help)
    sed -n '5,12p' "$0" | sed 's/^# \{0,1\}//'
    ;;
  *)
    exec "$@"
    ;;
esac
