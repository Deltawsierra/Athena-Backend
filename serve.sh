#!/bin/sh
# Starts Athena-Backend as it is meant to be served. `manage.py runserver` is for development:
# it has no bound on the callers it takes, and Django says itself that it is not for production.
#
#   ATHENA_BIND       where it listens, 127.0.0.1:8000 unless set. It speaks plain HTTP/1.1, so
#                     a proxy that ends TLS stands in front of it.
#   WEB_CONCURRENCY   how many processes, 3 unless set. The economics run cap is read from it.
#
# Each process answers on eight threads, and two of them are kept for stops
# (mythos_core.served_connections; safety/serving.py says which request is one). That worker is
# written for the gunicorn requirements.txt pins and for no other.
#
# An idle connection is kept longer than a proxy keeps its own, so that the proxy is the one that
# closes it, and never sends a stop into a connection that has just been closed.
#
# No access log: a line for each request is a write each thread stands in once nobody reads it.
set -eu

export WEB_CONCURRENCY="${WEB_CONCURRENCY:-3}"

exec gunicorn \
    --workers "$WEB_CONCURRENCY" --threads 8 \
    --worker-class mythos_core.served_connections.WholeRequestWorker \
    --worker-connections 1000 --keep-alive 75 \
    --bind "${ATHENA_BIND:-127.0.0.1:8000}" \
    --graceful-timeout 30 \
    --no-control-socket \
    safety.serving:application
