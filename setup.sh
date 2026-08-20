#!/bin/bash
# Wolf Hunter - Installation Script
# Run this on Kali Linux to set up Wolf Hunter

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

echo -e "${CYAN}"
echo "  ╦ ╦╔═╗╦  ╔═╗  ╦ ╦╦ ╦╔╗╔╔╦╗╔═╗╦═╗"
echo "  ║║║║ ║║  ╠╣   ╠═╣║ ║║║║ ║ ║╣ ╠╦╝"
echo "  ╚╩╝╚═╝╩═╝╚    ╩ ╩╚═╝╝╚╝ ╩ ╚═╝╩╚═"
echo -e "${NC}"
echo -e "${YELLOW}  Installation Script${NC}"
echo ""

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    echo -e "${YELLOW}[!] Not running as root. Some installations may fail.${NC}"
    echo -e "${YELLOW}    Consider running: sudo bash setup.sh${NC}"
    echo ""
fi

# Check OS
if [ -f /etc/os-release ]; then
    . /etc/os-release
    echo -e "${GREEN}[+] OS: $PRETTY_NAME${NC}"
else
    echo -e "${YELLOW}[!] Could not detect OS${NC}"
fi

# ──────────────────────────────────────────────
# Install Python dependencies
# ──────────────────────────────────────────────
echo ""
echo -e "${CYAN}[*] Installing Python dependencies...${NC}"

# Method 1: Try apt packages first (preferred on Kali)
echo -e "  ${CYAN}Trying apt packages...${NC}"
APT_PACKAGES="python3-rich python3-pyfiglet python3-requests python3-bs4 python3-nmap python3-jinja2 python3-lxml"
if [ "$EUID" -eq 0 ]; then
    apt update -qq 2>/dev/null
    for pkg in $APT_PACKAGES; do
        apt install -y -qq $pkg 2>/dev/null && echo -e "  ${GREEN}✓${NC} $pkg" || echo -e "  ${YELLOW}○${NC} $pkg (not in apt)"
    done
else
    echo -e "  ${YELLOW}Skipping apt install (not root)${NC}"
fi

# Method 2: pip with --break-system-packages (fallback for any missing)
echo ""
echo -e "  ${CYAN}Checking pip packages...${NC}"
MISSING_PIP=""
python3 -c "import rich" 2>/dev/null || MISSING_PIP="$MISSING_PIP rich"
python3 -c "import pyfiglet" 2>/dev/null || MISSING_PIP="$MISSING_PIP pyfiglet"
python3 -c "import requests" 2>/dev/null || MISSING_PIP="$MISSING_PIP requests"
python3 -c "import bs4" 2>/dev/null || MISSING_PIP="$MISSING_PIP beautifulsoup4"
python3 -c "import nmap" 2>/dev/null || MISSING_PIP="$MISSING_PIP python-nmap"
python3 -c "import jinja2" 2>/dev/null || MISSING_PIP="$MISSING_PIP jinja2"
python3 -c "import lxml" 2>/dev/null || MISSING_PIP="$MISSING_PIP lxml"

if [ -n "$MISSING_PIP" ]; then
    echo -e "  ${YELLOW}Installing missing packages via pip:${NC} $MISSING_PIP"
    pip3 install --break-system-packages $MISSING_PIP 2>/dev/null \
        || pip3 install $MISSING_PIP 2>/dev/null \
        || echo -e "  ${RED}✗ pip install failed. Try: pip3 install --break-system-packages -r requirements.txt${NC}"
else
    echo -e "  ${GREEN}✓ All Python packages already installed${NC}"
fi

# ──────────────────────────────────────────────
# Check and install system tools
# ──────────────────────────────────────────────
echo ""
echo -e "${CYAN}[*] Checking security tools...${NC}"

TOOLS_TO_CHECK="nmap nikto dirb gobuster sqlmap hydra medusa whatweb sslscan sslyze masscan wfuzz wafw00f dnsrecon whois dig curl wget wpscan joomscan droopescan cmseek commix enum4linux snmpwalk smbclient nbtscan ncrack arjun searchsploit john hashcat nc xsltproc jq"
MISSING_TOOLS=""

for tool in $TOOLS_TO_CHECK; do
    if command -v $tool &> /dev/null; then
        echo -e "  ${GREEN}✓${NC} $tool"
    else
        echo -e "  ${RED}✗${NC} $tool ${YELLOW}(missing)${NC}"
        MISSING_TOOLS="$MISSING_TOOLS $tool"
    fi
done

# ──────────────────────────────────────────────
# Smart installer with multi-source fallbacks
# ──────────────────────────────────────────────
# Individual install attempts are allowed to fail without aborting the script.
set +e

pip_install() {
    # Install a python package, tolerating PEP-668 "externally managed" envs.
    pip3 install --break-system-packages "$@" 2>/dev/null \
        || pipx install "$@" 2>/dev/null \
        || pip3 install "$@" 2>/dev/null
}

apt_install() {
    [ "$EUID" -eq 0 ] || return 1
    apt install -y -qq "$@" 2>/dev/null
}

go_install() {
    command -v go &> /dev/null || return 1
    go install "$1" 2>/dev/null || return 1
    # Make sure freshly-installed go binaries are reachable.
    local gobin="$(go env GOPATH 2>/dev/null)/bin"
    [ -d "$gobin" ] && export PATH="$PATH:$gobin"
    if [ "$EUID" -eq 0 ] && [ -d "$gobin" ]; then
        cp -f "$gobin/"* /usr/local/bin/ 2>/dev/null
    fi
    return 0
}

git_install_python() {
    # $1 = repo URL, $2 = command name, $3 = entry script (relative to repo)
    local url="$1" name="$2" entry="$3"
    local dest="/opt/$name"
    [ "$EUID" -eq 0 ] || dest="$HOME/.local/opt/$name"
    if [ ! -d "$dest" ]; then
        command -v git &> /dev/null || return 1
        git clone --depth 1 "$url" "$dest" 2>/dev/null || return 1
    fi
    # requirements, if present
    [ -f "$dest/requirements.txt" ] && pip3 install --break-system-packages -r "$dest/requirements.txt" 2>/dev/null
    local bindir="/usr/local/bin"
    [ "$EUID" -eq 0 ] || { bindir="$HOME/.local/bin"; mkdir -p "$bindir"; }
    printf '#!/bin/bash\nexec python3 "%s/%s" "$@"\n' "$dest" "$entry" > "$bindir/$name" 2>/dev/null || return 1
    chmod +x "$bindir/$name" 2>/dev/null
    command -v "$name" &> /dev/null
}

# Per-tool install recipe. Tries the best source for each missing tool.
install_tool() {
    local tool="$1"
    case "$tool" in
        droopescan)   apt_install droopescan || pip_install droopescan ;;
        arjun)        apt_install arjun || pip_install arjun ;;
        wafw00f)      apt_install wafw00f || pip_install wafw00f ;;
        dnsrecon)     apt_install dnsrecon || pip_install dnsrecon ;;
        sslyze)       apt_install sslyze || pip_install sslyze ;;
        wfuzz)        apt_install wfuzz || pip_install wfuzz ;;
        commix)       apt_install commix || git_install_python "https://github.com/commixproject/commix" "commix" "commix.py" ;;
        cmseek)       apt_install cmseek || git_install_python "https://github.com/Tuhinshubhra/CMSeeK" "cmseek" "cmseek.py" ;;
        joomscan)     apt_install joomscan ;;
        wpscan)       apt_install wpscan || { command -v gem &> /dev/null && gem install wpscan 2>/dev/null; } ;;
        nuclei)       apt_install nuclei || go_install "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest" ;;
        ffuf)         apt_install ffuf || go_install "github.com/ffuf/ffuf/v2@latest" ;;
        subfinder)    apt_install subfinder || go_install "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest" ;;
        httpx)        apt_install httpx-toolkit || go_install "github.com/projectdiscovery/httpx/cmd/httpx@latest" ;;
        katana)       apt_install katana || go_install "github.com/projectdiscovery/katana/cmd/katana@latest" ;;
        dalfox)       apt_install dalfox || go_install "github.com/hahwul/dalfox/v2@latest" ;;
        amass)        apt_install amass || go_install "github.com/owasp-amass/amass/v4/...@master" ;;
        feroxbuster)  apt_install feroxbuster || { command -v cargo &> /dev/null && cargo install feroxbuster 2>/dev/null; } ;;
        metasploit-framework|msfconsole) apt_install metasploit-framework ;;
        *)            apt_install "$tool" ;;   # generic: just try apt
    esac
}

# Try to install every missing core tool via the best available source.
if [ -n "$MISSING_TOOLS" ]; then
    echo ""
    echo -e "${CYAN}[*] Attempting to auto-install missing tools (apt → pip/pipx → go → git)...${NC}"
    if [ "$EUID" -ne 0 ]; then
        echo -e "  ${YELLOW}[!] Not root — apt installs will be skipped; pip/pipx/go/git fallbacks will still run.${NC}"
    fi
    STILL_MISSING=""
    for tool in $MISSING_TOOLS; do
        echo -e "  ${CYAN}Installing $tool...${NC}"
        install_tool "$tool"
        if command -v "$tool" &> /dev/null; then
            echo -e "  ${GREEN}✓ Installed $tool${NC}"
        else
            echo -e "  ${YELLOW}✗ Could not auto-install $tool${NC}"
            STILL_MISSING="$STILL_MISSING $tool"
        fi
    done
    if [ -n "$STILL_MISSING" ]; then
        echo -e "  ${YELLOW}Still missing (install manually):${NC}$STILL_MISSING"
    fi
fi

# Check (and auto-install) Go-based tools
echo ""
echo -e "${CYAN}[*] Checking Go-based tools...${NC}"
GO_TOOLS="ffuf nuclei subfinder httpx katana dalfox feroxbuster amass"
for tool in $GO_TOOLS; do
    if command -v $tool &> /dev/null; then
        echo -e "  ${GREEN}✓${NC} $tool"
    else
        echo -e "  ${CYAN}Installing $tool...${NC}"
        install_tool "$tool"
        if command -v $tool &> /dev/null; then
            echo -e "  ${GREEN}✓ Installed $tool${NC}"
        else
            echo -e "  ${YELLOW}○${NC} $tool ${YELLOW}(needs Go/cargo or GitHub release — not auto-installed)${NC}"
        fi
    fi
done

# Check (and offer to install) Metasploit
echo ""
echo -e "${CYAN}[*] Checking Metasploit Framework...${NC}"
if command -v msfconsole &> /dev/null; then
    echo -e "  ${GREEN}✓${NC} msfconsole"
else
    echo -e "  ${CYAN}Attempting to install metasploit-framework...${NC}"
    install_tool metasploit-framework
    if command -v msfconsole &> /dev/null; then
        echo -e "  ${GREEN}✓ Installed msfconsole${NC}"
    else
        echo -e "  ${YELLOW}○${NC} msfconsole ${YELLOW}(install: apt install metasploit-framework)${NC}"
    fi
fi

# Optional: Playwright for the headless-browser deep crawler (JS/SPA rendering)
echo ""
echo -e "${CYAN}[*] Checking optional headless-crawler dependency (Playwright)...${NC}"
if python3 -c "import playwright" 2>/dev/null; then
    echo -e "  ${GREEN}✓${NC} playwright (python)"
    python3 -m playwright install chromium 2>/dev/null && echo -e "  ${GREEN}✓ chromium browser ready${NC}" \
        || echo -e "  ${YELLOW}○ run: python3 -m playwright install chromium${NC}"
else
    echo -e "  ${YELLOW}○${NC} playwright not installed (deep crawler will fall back to requests)."
    echo -e "  ${CYAN}Installing playwright...${NC}"
    pip_install playwright && python3 -m playwright install chromium 2>/dev/null \
        && echo -e "  ${GREEN}✓ Installed playwright + chromium${NC}" \
        || echo -e "  ${YELLOW}○ Optional: pip3 install --break-system-packages playwright && python3 -m playwright install chromium${NC}"
fi

# Re-enable strict mode for the remainder of the script.
set -e

# Make executable
echo ""
echo -e "${CYAN}[*] Making wolf_hunter.py executable...${NC}"
chmod +x wolf_hunter.py
echo -e "${GREEN}[+] Done${NC}"

# Create symlink
if [ "$EUID" -eq 0 ]; then
    ln -sf "$(pwd)/wolf_hunter.py" /usr/local/bin/wolfhunter 2>/dev/null
    echo -e "${GREEN}[+] Symlink created: wolfhunter${NC}"
fi

# Final verification
echo ""
echo -e "${CYAN}[*] Verifying Python imports...${NC}"
python3 -c "
import sys
modules = {
    'rich': 'rich',
    'pyfiglet': 'pyfiglet',
    'requests': 'requests',
    'bs4': 'beautifulsoup4',
    'jinja2': 'jinja2',
    'lxml': 'lxml',
}
ok = 0
fail = 0
for mod, name in modules.items():
    try:
        __import__(mod)
        print(f'  ✓ {name}')
        ok += 1
    except ImportError:
        print(f'  ✗ {name} — MISSING')
        fail += 1
print()
if fail > 0:
    print(f'  {fail} package(s) missing. Run:')
    print(f'  pip3 install --break-system-packages -r requirements.txt')
    sys.exit(1)
else:
    print(f'  All {ok} packages OK')
" 2>/dev/null

echo ""
echo -e "${GREEN}╔══════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║   Wolf Hunter installed successfully!    ║${NC}"
echo -e "${GREEN}╠══════════════════════════════════════════╣${NC}"
echo -e "${GREEN}║                                          ║${NC}"
echo -e "${GREEN}║  Usage:                                  ║${NC}"
echo -e "${GREEN}║    python3 wolf_hunter.py                ║${NC}"
echo -e "${GREEN}║    python3 wolf_hunter.py -t TARGET      ║${NC}"
echo -e "${GREEN}║    wolfhunter -t TARGET -m deep          ║${NC}"
echo -e "${GREEN}║    wolfhunter --check-deps               ║${NC}"
echo -e "${GREEN}║                                          ║${NC}"
echo -e "${GREEN}╚══════════════════════════════════════════╝${NC}"
echo ""
