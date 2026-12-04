#!/usr/bin/env bash
# То же, что ./proba setup. В систему ничего не устанавливается.
exec "$(cd "$(dirname "$0")" && pwd -P)/proba" setup
