# 构建 Mailbucket（支持 linux/amd64、linux/arm64 多架构）
FROM --platform=$BUILDPLATFORM golang:1.26 AS build
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags='-s -w' -o /out/mailbucket ./cmd/mail-go

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=build /out/mailbucket /app/mailbucket
COPY prod/new_index.html /app/prod/new_index.html
COPY baseline/openapi.yaml /app/baseline/openapi.yaml
USER nonroot:nonroot
EXPOSE 8090
ENTRYPOINT ["/app/mailbucket"]
