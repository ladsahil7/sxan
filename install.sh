#!/bin/bash
# sxan installer for Kali Linux
set -e

GREEN="\033[92m"
CYAN="\033[96m"
YELLOW="\033[93m"
RESET="\033[0m"

echo -e "${CYAN}"
echo "  ███████╗██╗  ██╗ █████╗ ███╗   ██╗"
echo "  ██╔════╝╚██╗██╔╝██╔══██╗████╗  ██║"
echo "  ███████╗ ╚███╔╝ ███████║██╔██╗ ██║"
echo "  ╚════██║ ██╔██╗ ██╔══██║██║╚██╗██║"
echo "  ███████║██╔╝ ██╗██║  ██║██║ ╚████║"
echo "  ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝"
echo -e "${RESET}"
echo -e "${CYAN}  Installing sxan...${RESET}\n"

# Install Python deps
echo -e "${YELLOW}[*] Installing Python dependencies...${RESET}"
pip3 install -r requirements.txt --break-system-packages 2>/dev/null || pip3 install -r requirements.txt

# Optional: install enum4linux for SMB
if ! command -v enum4linux &>/dev/null; then
    echo -e "${YELLOW}[*] Installing enum4linux (optional, for SMB enumeration)...${RESET}"
    apt-get install -y enum4linux 2>/dev/null || true
fi

# Make executable
chmod +x sxan.py

# Create symlink so 'sxan' works from anywhere
if [ -w /usr/local/bin ]; then
    ln -sf "$(pwd)/sxan.py" /usr/local/bin/sxan
    echo -e "${GREEN}[+] Symlink created: /usr/local/bin/sxan${RESET}"
fi

echo -e "\n${GREEN}[+] sxan installed successfully!${RESET}"
echo -e "${CYAN}    Run: python3 sxan.py --help${RESET}"
echo -e "${CYAN}    Or:  sxan --help  (if symlink created)${RESET}\n"
