FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/jwt-auth .

FROM alpine:3.21
RUN addgroup -S app && adduser -S -G app app
WORKDIR /app
COPY --from=build /out/jwt-auth /app/jwt-auth
RUN mkdir -p /app/data && chown -R app:app /app
USER app
ENV ADDR=:8080
ENV DATA_FILE=/app/data/auth.json
EXPOSE 8080
VOLUME ["/app/data"]
ENTRYPOINT ["/app/jwt-auth"]
