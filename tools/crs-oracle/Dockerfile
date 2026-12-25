# Sidecar crs-oracle (ADR 029). Build multi-estágio; imagem final mínima (distroless static).
FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod ./
# Resolve a versão exata e baixa as dependências (gera go.sum).
RUN go mod tidy
COPY . .
# Binário estático, sem cgo.
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/crs-oracle .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/crs-oracle /crs-oracle
# Loopback por padrão; em container, defina CRS_ORACLE_ADDR=0.0.0.0:8099 e exponha só para o app ao lado.
ENV CRS_ORACLE_ADDR=0.0.0.0:8099
EXPOSE 8099
USER nonroot:nonroot
ENTRYPOINT ["/crs-oracle"]
