#
# Node container for frontend build ("build")
#
FROM node:current-trixie-slim@sha256:36793bcbb160a6a16cede1e62b93f84e26b78a972a8a4c0b879c1c12f22761ec AS www-build

RUN set -x \
    && apt-get update \
    && apt-get install --no-install-recommends -y \
    brotli wget ca-certificates unzip

WORKDIR /tmp/extjsresources

COPY misc/download_external_resources.sh /tmp/download_external_resources.sh
RUN /tmp/download_external_resources.sh

COPY www /app/www
WORKDIR /app/www/

RUN ["cp", "--preserve=all", "-R", "/tmp/extjsresources/.", \
    "/app/www/public/resources/external" ]

RUN ["npm", "ci", "--ignore-scripts"]

ARG SERTIFIKATSOK_VERSION

RUN ["npm", "run", "build"]

RUN [ "find", "dist", "-type", "f", "-not", "-name", "*.woff2", \
    "-not", "-name", "*.woff", "-execdir", "brotli", "{}", ";" ]

#
# Python base container
#
FROM python:3.14.9-slim-trixie@sha256:35caba83af2fe6da9a5d922f9b0156f21d1246a48278c58a08bd253303ba42e8 AS python-base

#
# Python container for building
#
FROM python-base AS build

RUN set -x \
    && apt-get update \
    && apt-get install --no-install-recommends -y \
    gcc curl libc6-dev

# Download and install rustup
RUN set -x && curl https://sh.rustup.rs -sSf | sh -s -- -y \
    --default-toolchain stable --profile minimal

ENV PATH="/root/.cargo/bin/:${PATH}"

COPY --from=ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f /uv /usr/local/bin/uv

# - Silence uv complaining about not being able to use hard links,
# - tell uv to byte-compile packages for faster application startups,
# - prevent uv from accidentally downloading isolated Python builds,
# - pick a Python and finally declare `/app` as the target for `uv sync`.
ENV UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    UV_PYTHON_DOWNLOADS=never \
    UV_PYTHON=python3.14 \
    UV_PROJECT_ENVIRONMENT=/app

WORKDIR /src

# build ruldap3
COPY ruldap3 /src/ruldap3

RUN --mount=type=cache,target=/root/.cache \
    --mount=type=bind,source=uv.lock,target=uv.lock \
    --mount=type=bind,source=pyproject.toml,target=pyproject.toml \
    --mount=type=bind,source=api/pyproject.toml,target=api/pyproject.toml \
    --mount=type=bind,source=testserver/pyproject.toml,target=testserver/pyproject.toml \
    uv sync \
    --locked \
    --no-dev \
    --no-editable \
    --package ruldap3

# install external dependencies
RUN --mount=type=cache,target=/root/.cache \
    --mount=type=bind,source=uv.lock,target=uv.lock \
    --mount=type=bind,source=pyproject.toml,target=pyproject.toml \
    --mount=type=bind,source=api/pyproject.toml,target=api/pyproject.toml \
    --mount=type=bind,source=testserver/pyproject.toml,target=testserver/pyproject.toml \
    uv sync \
    --locked \
    --no-dev \
    --no-editable \
    --package sertifikatsok \
    --no-install-project

# install the main application
COPY api /src/api
RUN --mount=type=cache,target=/root/.cache \
    --mount=type=bind,source=uv.lock,target=uv.lock \
    --mount=type=bind,source=pyproject.toml,target=pyproject.toml \
    --mount=type=bind,source=testserver/pyproject.toml,target=testserver/pyproject.toml \
    uv sync \
    --locked \
    --no-dev \
    --no-editable \
    --package sertifikatsok

#
# Python container for testing
#
FROM build AS test

COPY testserver /src/testserver
RUN --mount=type=cache,target=/root/.cache \
    --mount=type=bind,source=pyproject.toml,target=pyproject.toml \
    --mount=type=bind,source=uv.lock,target=uv.lock \
    uv sync \
    --locked \
    --no-editable \
    --package sertifikatsok \
    --package testserver

ENV PATH="/app/bin:${PATH}"

WORKDIR /app

#
# PROD container
#
FROM python-base

ARG SERTIFIKATSOK_VERSION

ENV PATH="/app/bin:${PATH}" APP_VERSION="${SERTIFIKATSOK_VERSION}"

RUN <<EOT
groupadd -r app -g 1001
useradd -r -d /app/ -g app -N app -u 1001
EOT

COPY docker-entrypoint.sh /
COPY --from=www-build --chown=app:app /app/www/dist /www/
COPY --from=build --chown=app:app /app /app
COPY --chown=app:app api/certs /app/certs

USER app
WORKDIR /app

# just so that it runs with default settings
RUN mkdir /app/database/ /app/crls

ENTRYPOINT ["/docker-entrypoint.sh"]
