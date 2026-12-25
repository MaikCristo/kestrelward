# Sidecar crs-oracle (ADR 029). Build multi-estágio; imagem final mínima (distroless static).
# Go 1.27: o motor coraza (CRS completo) exige go >= 1.26. As regras do CRS vêm embutidas no binário
# (embed.FS do módulo coraza-coreruleset), então a imagem final não precisa de arquivos de regra externos.
FROM golang:1.27-alpine AS build
WORKDIR /src
# Copia o manifesto E o go.sum fixado: build reprodutível e verificado (não regenera com tidy).
COPY go.mod go.sum ./
RUN go mod download && go mod verify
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
