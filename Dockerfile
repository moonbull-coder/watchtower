FROM golang:1.26-bookworm AS tools
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.16.0 && \
    go install github.com/projectdiscovery/httpx/cmd/httpx@v1.12.0

FROM python:3.12-slim
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/*
COPY --from=tools /go/bin/subfinder /go/bin/httpx /usr/local/bin/
RUN useradd -m app && mkdir /data && chown app /data
WORKDIR /app
COPY watchtower.py .
USER app
CMD ["python", "-u", "watchtower.py"]