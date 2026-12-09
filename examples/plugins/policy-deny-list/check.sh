#!/bin/sh
read line
case "$line" in
  *'"name":"forbidden"'*) printf '%s\n' '{"result":{"decision":"deny","message":"workspace name is forbidden"}}' ;;
  *) printf '%s\n' '{"result":{"decision":"allow"}}' ;;
esac
