FROM debian:13-slim@sha256:ab3b3c8c5159eebfca4376430132d53c4d425f869c765ecbe47177a030da575d
ARG INSTALL_ORDER
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates dbus-x11 libnss3-tools openbox openssl sudo xauth xvfb \
    && useradd --create-home --uid 10001 --user-group mail-owner \
    && chmod 0700 /home/mail-owner
RUN --mount=type=bind,source=.,target=/inputs,readonly \
    VOLPAROSSA_DISPOSABLE_BUILD=hosted sh /inputs/browser-mail-coinstall.sh "$INSTALL_ORDER"
