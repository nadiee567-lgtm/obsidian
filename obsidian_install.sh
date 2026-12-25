#!/bin/bash
# OBSIDIAN Installer — Linux
# Installs OBSIDIAN on any Linux distribution

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

echo ""
echo -e "${CYAN}${BOLD}⬛ OBSIDIAN — Linux Installer${NC}"
echo -e "${CYAN}────────────────────────────────────────${NC}"
echo ""

# Detect package manager
if command -v dnf &>/dev/null; then
    PKG="dnf"
    PKG_INSTALL="sudo dnf install -y"
elif command -v apt-get &>/dev/null; then
    PKG="apt"
    PKG_INSTALL="sudo apt-get install -y"
elif command -v pacman &>/dev/null; then
    PKG="pacman"
    PKG_INSTALL="sudo pacman -S --noconfirm"
else
    echo -e "${RED}[!] Package manager not recognized${NC}"
    exit 1
fi
echo -e "${BLUE}[*] Detected distro: $PKG${NC}"

# Detect RAM
RAM_MB=$(free -m | awk '/^Mem:/{print $2}')
RAM_GB=$((RAM_MB / 1024))
echo -e "${BLUE}[*] RAM detected: ${RAM_GB}GB${NC}"
if [ "$RAM_GB" -lt 4 ]; then
    echo -e "${YELLOW}[!] 4GB+ RAM recommended (8GB+ if you also run the local AI model)${NC}"
else
    echo -e "${GREEN}[+] RAM OK${NC}"
fi

# Create directories
echo ""
echo -e "${BLUE}[*] Creating directory structure...${NC}"
mkdir -p ~/.obsidian
mkdir -p ~/obsidian-cases
mkdir -p ~/obsidian-static

# Check Python 3
echo -e "${BLUE}[*] Checking Python 3...${NC}"
if ! command -v python3 &>/dev/null; then
    echo -e "${YELLOW}[*] Installing Python 3...${NC}"
    $PKG_INSTALL python3 python3-pip
fi
PYTHON_VER=$(python3 --version 2>&1)
echo -e "${GREEN}[+] $PYTHON_VER${NC}"

# Install Python dependencies in a project-local venv.
# A venv keeps the system Python clean and works on distros that block global
# pip (PEP 668: Arch/currOS, Debian 12+, Fedora). It installs the FULL
# requirements.txt (Flask, cryptography, beautifulsoup4, PyYAML, mmh3, ...),
# not a partial list -- OBSIDIAN needs all of them to start.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
echo -e "${BLUE}[*] Setting up Python environment (.venv)...${NC}"
if [ ! -d "$SCRIPT_DIR/.venv" ]; then
    python3 -m venv "$SCRIPT_DIR/.venv"
fi
"$SCRIPT_DIR/.venv/bin/pip" install -q --upgrade pip
"$SCRIPT_DIR/.venv/bin/pip" install -q -r "$SCRIPT_DIR/requirements.txt"
echo -e "${GREEN}[+] Python dependencies installed (from requirements.txt)${NC}"

# Install system tools
echo -e "${BLUE}[*] Installing recon tools...${NC}"
# dig (bind-utils/dnsutils/bind) backs every DNS transform; exiftool the metadata ones.
# Errors are shown: a silent failure left half the transforms "not installed".
if [ "$PKG" = "dnf" ]; then
    sudo dnf install -y nmap whois curl wget bind-utils perl-Image-ExifTool \
        || echo -e "${YELLOW}[!] some system tools failed to install -- see the error above${NC}"
elif [ "$PKG" = "apt" ]; then
    sudo apt-get install -y nmap whois curl wget dnsutils libimage-exiftool-perl \
        || echo -e "${YELLOW}[!] some system tools failed to install -- see the error above${NC}"
elif [ "$PKG" = "pacman" ]; then
    sudo pacman -S --noconfirm nmap whois curl wget bind perl-image-exiftool \
        || echo -e "${YELLOW}[!] some system tools failed to install -- see the error above${NC}"
fi

# Optional OSINT CLIs (holehe, maigret, theHarvester) -- isolated with pipx so
# each gets its own env and lands on PATH (OBSIDIAN calls them as commands).
# They are optional: without them the app just shows "not installed".
echo -e "${BLUE}[*] Installing optional OSINT tools (holehe, maigret, theHarvester)...${NC}"
if command -v pipx &>/dev/null; then
    pipx install holehe 2>/dev/null || true
    pipx install maigret 2>/dev/null || true
    pipx install theHarvester 2>/dev/null || true
    echo -e "${GREEN}[+] OSINT CLIs installed${NC}"
else
    echo -e "${YELLOW}[i] pipx not found — skipping. Install later:  pipx install holehe maigret theHarvester${NC}"
fi

# ── Pentest tools (optional) — powers the Tools view ────────────────────────────
echo ""
echo -e "${CYAN}${BOLD}[*] Pentest tools (optional)${NC}"
echo -e "${CYAN}    Fills the Tools view (Kali / Parrot / REMnux / BlackArch) with${NC}"
echo -e "${CYAN}    nmap, sqlmap, nikto, gobuster, masscan, ffuf, hydra, hashcat,${NC}"
echo -e "${CYAN}    john, binwalk, exiftool, steghide, olevba and more. ~190 MB.${NC}"
echo -e "${CYAN}    Skippable — missing tools just show a notice in the Tools view.${NC}"
echo ""
read -p "$(echo -e "${YELLOW}Install pentest tools? [Y/n]: ${NC}")" INSTALL_PENTEST
INSTALL_PENTEST=${INSTALL_PENTEST:-Y}
if [[ "$INSTALL_PENTEST" =~ ^[Yy]$ ]]; then
    echo -e "${BLUE}[*] Installing pentest tools (this may take a few minutes)...${NC}"
    if [ "$PKG" = "apt" ]; then
        sudo apt-get install -y --no-install-recommends \
            nmap nikto sqlmap gobuster dirb whatweb dmitry wfuzz hashid john binwalk \
            libimage-exiftool-perl steghide arp-scan netcat-traditional masscan wafw00f \
            dnsrecon dnsenum sublist3r ffuf hydra medusa hashcat crunch cewl wifite 2>/dev/null || true
    elif [ "$PKG" = "dnf" ]; then
        sudo dnf install -y nmap nikto sqlmap john binwalk perl-Image-ExifTool steghide \
            masscan hydra hashcat crunch 2>/dev/null || true
    elif [ "$PKG" = "pacman" ]; then
        sudo pacman -S --noconfirm nmap nikto sqlmap john binwalk perl-image-exiftool steghide \
            masscan hydra hashcat crunch 2>/dev/null || true
    fi
    # malware/doc analysis (pip, cross-distro): olevba, mraptor, xortool
    pipx install oletools 2>/dev/null || pip3 install --user oletools --quiet 2>/dev/null || true
    pipx install xortool 2>/dev/null || pip3 install --user xortool --quiet 2>/dev/null || true
    echo -e "${GREEN}[+] Pentest tools installed (any missing ones show a notice in the Tools view)${NC}"
else
    echo -e "${YELLOW}[*] Skipped — install anytime; the Tools view shows what is available${NC}"
fi

# Download vis.js if missing
if [ ! -f ~/obsidian-static/vis-network.min.js ]; then
    echo -e "${BLUE}[*] Downloading vis-network.js...${NC}"
    curl -sL "https://unpkg.com/vis-network@9.1.9/standalone/umd/vis-network.min.js" \
         -o ~/obsidian-static/vis-network.min.js 2>/dev/null || \
    wget -q "https://unpkg.com/vis-network@9.1.9/standalone/umd/vis-network.min.js" \
         -O ~/obsidian-static/vis-network.min.js 2>/dev/null || true
    if [ -f ~/obsidian-static/vis-network.min.js ]; then
        echo -e "${GREEN}[+] vis-network.js downloaded${NC}"
    else
        echo -e "${YELLOW}[!] vis-network.js not downloaded — graph may not work offline${NC}"
    fi
fi

# Download MapLibre GL (live world map) if missing
if [ ! -f ~/obsidian-static/maplibre-gl.min.js ]; then
    echo -e "${BLUE}[*] Downloading MapLibre GL (live map)...${NC}"
    curl -sL "https://cdn.jsdelivr.net/npm/maplibre-gl@5.24.0/dist/maplibre-gl.js" \
         -o ~/obsidian-static/maplibre-gl.min.js 2>/dev/null || true
    curl -sL "https://cdn.jsdelivr.net/npm/maplibre-gl@5.24.0/dist/maplibre-gl.css" \
         -o ~/obsidian-static/maplibre-gl.css 2>/dev/null || true
    [ -f ~/obsidian-static/maplibre-gl.min.js ] && \
        echo -e "${GREEN}[+] MapLibre GL downloaded${NC}" || \
        echo -e "${YELLOW}[!] MapLibre not downloaded — the map tab will show a notice (OBSIDIAN also auto-fetches it on first run)${NC}"
fi

# OBSIDIAN runs from this cloned repo -- obsidian_web.py needs the core/ package
# and web/ templates next to it, so we do NOT copy it out. ~/.obsidian only holds
# config, auth and the encrypted key vault (the app creates those itself).
echo -e "${GREEN}[+] OBSIDIAN will run from: $SCRIPT_DIR${NC}"

# OBSIDIAN is free and open -- no licenses or tiers.

# ── Tailscale -- remote access ─────────────────────────────────────────────────
echo ""
echo -e "${CYAN}${BOLD}━━━ Remote access with Tailscale (optional) ━━━${NC}"
echo -e "${CYAN}    Access OBSIDIAN from anywhere — traveling,${NC}"
echo -e "${CYAN}    from your phone, or any network. No port forwarding needed.${NC}"
echo ""
read -p "$(echo -e "${YELLOW}Install Tailscale for remote access? [Y/n]: ${NC}")" INSTALL_TAILSCALE
INSTALL_TAILSCALE=${INSTALL_TAILSCALE:-Y}

if [[ "$INSTALL_TAILSCALE" =~ ^[Yy]$ ]]; then
    if command -v tailscale &>/dev/null; then
        echo -e "${GREEN}[+] Tailscale is already installed${NC}"
        TS_IP=$(tailscale ip -4 2>/dev/null || echo "")
        if [ -n "$TS_IP" ]; then
            echo -e "${GREEN}[+] Your Tailscale IP: ${BOLD}$TS_IP${NC}"
            echo -e "${GREEN}[+] OBSIDIAN accessible at: http://$TS_IP:8767${NC}"
        else
            echo -e "${YELLOW}[!] Tailscale installed but not connected${NC}"
            echo -e "${YELLOW}    Run: sudo tailscale up${NC}"
        fi
    else
        echo -e "${BLUE}[*] Installing Tailscale...${NC}"
        curl -fsSL https://tailscale.com/install.sh | sh 2>/dev/null || true

        if command -v tailscale &>/dev/null; then
            echo -e "${GREEN}[+] Tailscale installed${NC}"
            sudo systemctl enable --now tailscaled 2>/dev/null || true
            echo ""
            echo -e "${YELLOW}${BOLD}━━━ IMPORTANT — Connect Tailscale ━━━${NC}"
            echo -e "${YELLOW}Run this command and open the link that appears:${NC}"
            echo -e "${BOLD}    sudo tailscale up${NC}"
            echo ""
            echo -e "${YELLOW}Then on your phone:${NC}"
            echo -e "  1. Install Tailscale from Play Store or App Store"
            echo -e "  2. Sign in with the same account"
            echo -e "  3. Open in your phone browser: ${BOLD}http://[YOUR-TAILSCALE-IP]:8767${NC}"
            echo ""
        else
            echo -e "${RED}[!] Could not install Tailscale automatically${NC}"
            echo -e "${YELLOW}    Install manually from: https://tailscale.com/download${NC}"
        fi
    fi
else
    echo -e "${CYAN}[i] Tailscale skipped — OBSIDIAN accessible on local network only${NC}"
    echo -e "${CYAN}    You can install it later from: https://tailscale.com/download${NC}"
fi

# Create global command
echo ""
echo -e "${BLUE}[*] Creating 'obsidian-web' command...${NC}"
mkdir -p ~/.local/bin
cat > ~/.local/bin/obsidian-web << EOF
#!/bin/bash
# Runs OBSIDIAN from its repo using the project venv.
cd "$SCRIPT_DIR"
exec "$SCRIPT_DIR/.venv/bin/python" obsidian_web.py "\$@"
EOF
chmod +x ~/.local/bin/obsidian-web

# Add to PATH if missing
for rc in ~/.bashrc ~/.zshrc; do   # zsh tambien: antes solo .bashrc
    [ -f "$rc" ] || continue
    if ! grep -q 'export PATH.*\.local/bin' "$rc" 2>/dev/null; then
        echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$rc"
    fi
done

echo ""
echo -e "${GREEN}${BOLD}✅ OBSIDIAN installed successfully${NC}"
echo -e "${CYAN}────────────────────────────────────────${NC}"
echo -e "${BOLD}To start:${NC}"
echo -e "  ${YELLOW}obsidian-web${NC}           → Start server"
echo -e "  ${YELLOW}obsidian-web &${NC}         → Start in background"
echo ""
echo -e "${BOLD}Access:${NC}"
echo -e "  ${YELLOW}http://localhost:8767${NC}      → Local browser"
LOCAL_IP=$(hostname -I 2>/dev/null | awk '{print $1}')
if [ -n "$LOCAL_IP" ]; then
    echo -e "  ${YELLOW}http://$LOCAL_IP:8767${NC}  → Local network / phone"
fi
TS_IP=$(tailscale ip -4 2>/dev/null || echo "")
if [ -n "$TS_IP" ]; then
    echo -e "  ${YELLOW}http://$TS_IP:8767${NC}     → ${GREEN}From anywhere (Tailscale)${NC}"
fi
echo ""
echo -e "${BOLD}Remote access from phone:${NC}"
echo -e "  1. Install Tailscale on your phone (Play Store / App Store)"
echo -e "  2. Sign in with the same account"
echo -e "  3. Open in browser: ${YELLOW}http://[TAILSCALE-IP]:8767${NC}"
echo ""
echo -e "${CYAN}⬛ OBSIDIAN — Your data. Your control.${NC}"
echo ""
