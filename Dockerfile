# IIS Scanner: CLI + web UI + third-party tools in one image.
#   docker compose up -d --build              web UI on 127.0.0.1:5070
#   docker compose run --rm cli <url> [opts]  terminal scan

# shortscan (tilde enumeration), built from source at a pinned release.
FROM golang:1.22-bookworm AS shortscan
ARG SHORTSCAN_VERSION=v0.9.2
RUN CGO_ENABLED=0 GOBIN=/out go install github.com/bitquark/shortscan/cmd/shortscan@${SHORTSCAN_VERSION}

FROM python:3.12-slim-bookworm
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    IISSCAN_DATA=/data \
    IISSCAN_WORDLIST_DIR=/opt/wordlists

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --from=shortscan /out/shortscan /usr/local/bin/shortscan

# SecLists IIS discovery lists referenced by HackTricks (selectable in the UI / via --wordlist),
# pinned to a commit. The old IIS.fuzz.txt now lives at Web-Servers/IIS.txt.
ARG SECLISTS_REF=9da935688c0f18a57964f436962aab9e106b1855
ADD https://raw.githubusercontent.com/danielmiessler/SecLists/${SECLISTS_REF}/Discovery/Web-Content/Web-Servers/IIS.txt /opt/wordlists/seclists-IIS.txt
ADD https://raw.githubusercontent.com/danielmiessler/SecLists/${SECLISTS_REF}/Discovery/Web-Content/Web-Servers/IIS-systemweb.txt /opt/wordlists/seclists-IIS-systemweb.txt

COPY pyproject.toml README.md VERSION ./
COPY iisscan ./iisscan
RUN pip install --no-cache-dir --no-deps . \
 && useradd -m -u 1000 scanner \
 && mkdir -p /data /reports \
 && chown scanner:scanner /data /reports \
 && chmod 644 /opt/wordlists/*

USER scanner
WORKDIR /reports
EXPOSE 5070
ENTRYPOINT ["iis-scanner"]
CMD ["--help"]
