FROM cgr.dev/chainguard/wolfi-base

ARG TARGETPLATFORM

WORKDIR /app

RUN apk add --no-cache ca-certificates libgcc && chown 65532:65532 /app

COPY --chmod=0755 $TARGETPLATFORM/fcp-cli /usr/local/bin/fcp-cli

USER 65532:65532

ENTRYPOINT ["/usr/local/bin/fcp-cli"]
