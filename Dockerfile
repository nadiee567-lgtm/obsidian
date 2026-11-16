# OBSIDIAN -- reproducible image (F7 step 100)
FROM python:3.13-slim

# System tools that enrich some transforms (all optional: the engine degrades if
# missing). nuclei/playwright are left out on purpose to keep the image light --
# add them separately if needed.
RUN apt-get update && apt-get install -y --no-install-recommends \
        dnsutils whois libimage-exiftool-perl nmap ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Python deps first (better layer caching)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Correr como usuario NO-root (antes corria como root). El vault y los casos viven
# bajo el home de ese usuario.
RUN useradd --create-home --uid 10001 obsidian \
    && chown -R obsidian:obsidian /app
USER obsidian
ENV HOME=/home/obsidian

# Persistent data (workspaces + vault) outside the container
VOLUME ["/home/obsidian/.obsidian"]
EXPOSE 8767

# Bind to every interface INSIDE the container; expose the port carefully.
# Nota: con OBSIDIAN_HOST=0.0.0.0, _terminal_allowed() es False -> la terminal web
# y la ejecucion de tools en host/distro quedan DESHABILITADAS por defecto en Docker
# (hay que OBSIDIAN_TERMINAL_EXPOSED=1 para habilitarlas a proposito).
ENV OBSIDIAN_HOST=0.0.0.0
# OBSIDIAN_PASSWORD must be passed at runtime (-e OBSIDIAN_PASSWORD=...)

# /login es publico (sin auth) -> buen sondeo de salud sin credenciales.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8767/login', timeout=4).status==200 else 1)"

CMD ["python", "obsidian_web.py"]
