# This service's image. Written, not built: no Docker ran where this was written (README, "In a container").
#
#     docker build --secret id=mythos_core_token,src=FILE --file deploy/Dockerfile --tag athena-backend:local .
#
# FILE holds a token that may read the private core, and nothing else. It is lent to one step and is in no layer.
# Needs BuildKit (Docker 23 or later). No secret goes into the image: deploy/compose.yaml hands them in as the
# container starts. The site (npm run build, dist/) is not in it: this is the service behind it.
#
# The base by its digest, so that the same line means the same bytes: python:3.12-slim-bookworm as the registry
# had it on 29 December 2026. Move it with every security fix of the base: a pin never moved keeps every flaw.
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS made
# git fetches the core at the commit requirements.txt names. It stays in this stage.
RUN apt-get update && apt-get install --yes --no-install-recommends ca-certificates git
WORKDIR /srv/athena-backend
COPY requirements.txt ./
# Every package is pinned to its version and the core to its commit, without hashes: a version is the same name,
# not proven the same bytes. What this build took is written into the image (what-was-installed.txt).
# The token reaches git through a helper that reads the file: it is in no address, no argument and no variable.
RUN --mount=type=secret,id=mythos_core_token,required=true \
    export GIT_TERMINAL_PROMPT=0 GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=credential.https://github.com.helper \
        GIT_CONFIG_VALUE_0='!f() { echo username=x-access-token; echo "password=$(cat /run/secrets/mythos_core_token)"; }; f' \
 && python -m venv --without-pip /opt/athena-backend \
 && pip --python /opt/athena-backend/bin/python install --no-cache-dir --requirement requirements.txt \
 && pip --python /opt/athena-backend/bin/python freeze > /opt/athena-backend/what-was-installed.txt
COPY . ./
# Compiled here, since nothing can be written beside the source later. Readable by all, writable by root alone.
RUN python -m compileall -q --invalidation-mode unchecked-hash . \
 && chmod --recursive a+rX,go-w /srv/athena-backend /opt/athena-backend

FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
# The three libraries WeasyPrint draws a report with. Without them a report is drawn by ReportLab, more plainly.
RUN apt-get update \
 && apt-get install --yes --no-install-recommends libharfbuzz-subset0 libpango-1.0-0 libpangoft2-1.0-0 \
 && rm -rf /var/lib/apt/lists
COPY --from=made /opt/athena-backend /opt/athena-backend
COPY --from=made /srv/athena-backend /srv/athena-backend
# A user with no rights, no home and no shell, by a number the host has no user for; and the folders it may write,
# made here because a new volume takes its owner from them. Then what a stranger inside would use goes: the package
# managers, perl and bash. The base never had a compiler or git. sh stays, because serve.sh is what starts gunicorn.
RUN groupadd --system --gid 10001 athena \
 && useradd --system --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin athena \
 && install --directory --owner 10001 --group 10001 --mode 0700 /srv/athena-backend/media /var/lib/athena-backend \
 && rm -rf /usr/local/bin/pip* /usr/local/lib/python3.12/site-packages/pip* \
        /usr/bin/apt* /usr/bin/dpkg* /usr/bin/perl* /bin/bash /bin/rbash
ENV PATH=/opt/athena-backend/bin:/usr/local/bin:/usr/bin:/bin \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    DJANGO_DB_PATH=/var/lib/athena-backend/athena.sqlite3
WORKDIR /srv/athena-backend
USER 10001:10001
EXPOSE 8000
# "Healthy" means that a stop could be taken (deploy/health.py). A service whose engine is away is healthy.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 CMD ["python", "deploy/health.py"]
# What `docker stop` sends. gunicorn takes no new request, answers the ones it has (serve.sh, 30 s) and ends.
STOPSIGNAL SIGTERM
ENTRYPOINT ["python", "deploy/start.py"]
CMD ["./serve.sh"]
