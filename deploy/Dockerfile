# 有兩個 image，都在專案的最上層建。版本會寫在 image 的標籤和 version 指令裡：
#   docker build -f deploy/Dockerfile --build-arg VERSION=<版本> -t ldapdesk:<版本> .                          管理網頁、collect、tui 和全部的指令
#   docker build -f deploy/Dockerfile --build-arg VERSION=<版本> --target portal -t ldapdesk-portal:<版本> .   只有自助頁

# 要換新的 Go，把版本和 sha256 一起改。sha256 用 docker buildx imagetools inspect golang:<版本> 看
FROM --platform=$BUILDPLATFORM golang:1.26.12-alpine3.25@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
WORKDIR /src
COPY . .
ARG VERSION
RUN test -n "$VERSION" || { echo '要說是哪一版：--build-arg VERSION=<版本>' >&2; exit 1; }
ARG TARGETOS TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.release=$VERSION" -o /out/ ./cmd/ldapdesk ./cmd/ldapdesk-portal

# 只有執行檔和 CA 憑證。沒有 shell，也沒有別的檔案
FROM scratch AS portal
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/ldapdesk-portal /ldapdesk-portal
ARG VERSION
LABEL org.opencontainers.image.version=$VERSION
USER 65532:65532
ENTRYPOINT ["/ldapdesk-portal"]

# 不是 image：單一個執行檔，放在 release 給人下載，在自己的電腦上開終端機介面
FROM scratch AS file
COPY --from=build /out/ldapdesk /ldapdesk

# 這個放最後，沒有寫 --target 就是它
FROM scratch AS ldapdesk
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/ldapdesk /ldapdesk
ARG VERSION
LABEL org.opencontainers.image.version=$VERSION
USER 65532:65532
ENTRYPOINT ["/ldapdesk"]
