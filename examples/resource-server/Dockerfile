FROM golang:1.27 AS builder

WORKDIR /app

COPY . ./

RUN CGO_ENABLED=0 GOOS=linux go build -o /resource-server .

FROM gcr.io/distroless/static-debian13:nonroot AS runner

WORKDIR /

COPY --from=builder --chown=nonroot:nonroot /resource-server /usr/bin/resource-server

EXPOSE 8080

USER nonroot:nonroot

ENTRYPOINT ["resource-server"]
