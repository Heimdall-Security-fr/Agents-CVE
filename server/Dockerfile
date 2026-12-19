# ── Stage 1 : Cross-compile HeimdallAgent.exe via Wine + PyInstaller ─────────
# Exe Windows : Python 3.12 (Windows, 64 bits) sous Wine + PyInstaller 6.
# L'ancienne image cdrx/pyinstaller-windows (Python 3.7, PyInstaller 5, plus
# maintenue) produisait un exe que Defender classait en cheval de Troie, et
# limitait le code de l'agent à la syntaxe Python 3.7.
# Versions figées : ce sont celles construites et testées sur un vrai Windows par
# .github/workflows/windows-agent.yml (démarrage, service SYSTEM, Defender).
# Python 3.12 demande Windows 8.1 / Server 2012 R2 ou plus récent.
FROM tobix/pywine:3.12 AS win-builder
WORKDIR /src
RUN wine python -m pip install --disable-pip-version-check --no-cache-dir --quiet \
        "pyinstaller==6.22.3" "requests==2.34.2" "pillow==13.0.0" "pystray==0.19.5" \
    && (wine python -m pip install --disable-pip-version-check --no-cache-dir --quiet \
            --only-binary=:all: "yara-python==4.5.4" \
        || echo "AVERTISSEMENT : yara-python indisponible, agent Windows sans analyse YARA") \
    && wine python -c "import pystray, PIL.Image, PIL.ImageDraw, requests, tkinter; print('deps OK')"
COPY windows_agent_tray.py make_icon.py VERSION ./
COPY server/static/heimdall-logo.png .
ARG AGENT_VERSION=""
RUN V="$AGENT_VERSION"; \
    printf '%s' "$V" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || V="$(tr -d ' \r\n' < VERSION)"; \
    sed -i "s/^AGENT_VERSION = \"[^\"]*\"/AGENT_VERSION = \"${V}\"/" windows_agent_tray.py; \
    grep -q "^AGENT_VERSION = \"${V}\"" windows_agent_tray.py && echo "Agent Windows version ${V}"
RUN wine python make_icon.py heimdall-logo.png heimdall.ico && test -s heimdall.ico
# Exe unique (--onefile) : c'est le format que la mise à jour automatique et le
# script d'installation remplacent.
RUN wine pyinstaller --noconfirm --clean \
    --onefile \
    --windowed \
    --name HeimdallAgent \
    --icon heimdall.ico \
    --hidden-import pystray._win32 \
    --hidden-import yara \
    --collect-all pystray \
    --add-data "heimdall-logo.png;." \
    windows_agent_tray.py \
    && test -s dist/HeimdallAgent.exe

FROM python:3.11-slim

WORKDIR /app

# upgrade : correctifs de sécurité Debian (openssl, zlib…) publiés depuis l'image de base
RUN apt-get update && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

# pip/setuptools/wheel de l'image de base sont souvent en retard (CVE signalées par Docker Scout)
COPY server/requirements.txt .
RUN pip install --no-cache-dir --upgrade pip setuptools wheel \
    && pip install --no-cache-dir -r requirements.txt

# Code du serveur
COPY server/ .

# Fichiers agents (aussi accessibles via les endpoints /static/)
COPY mini_agent.py        /app/mini_agent.py
COPY windows_agent_tray.py /app/windows_agent_tray.py
COPY build_windows.ps1    /app/build_windows.ps1

# Même version partout : agents servis (/static/mini_agent.py…) ET version publiée par
# le serveur (/api/agent/version). Sans cela, un agent mis à jour verrait toujours une
# version « plus récente » et se mettrait à jour en boucle.
COPY VERSION /tmp/VERSION
ARG AGENT_VERSION=""
RUN V="$AGENT_VERSION"; \
    printf '%s' "$V" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || V="$(tr -d ' \r\n' < /tmp/VERSION)"; \
    sed -i "s/^AGENT_VERSION = \"[^\"]*\"/AGENT_VERSION = \"${V}\"/" /app/mini_agent.py /app/windows_agent_tray.py; \
    grep -q "^AGENT_VERSION = \"${V}\"" /app/mini_agent.py && \
    echo "${V}" > /app/.agent_version && rm /tmp/VERSION && echo "Serveur agent version ${V}"

# Répertoire static + exe cross-compilé depuis le stage 1
RUN mkdir -p /app/static
COPY --from=win-builder /src/dist/HeimdallAgent.exe /app/static/heimdall-agent.exe

EXPOSE 4000
CMD ["python", "main_server.py"]
