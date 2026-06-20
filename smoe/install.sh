#!/usr/bin/env bash
# SMOE installer: sets up Python deps, Ollama, the correct local model for
# this machine's RAM, and (optionally) a system service.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENGINE_DIR="$SCRIPT_DIR/engine"
ENDPOINT="http://localhost:8080"

log() { echo "[install] $*"; }
err() { echo "[install] ERROR: $*" >&2; }

# --- 1. Detect OS -----------------------------------------------------------

OS="unknown"
case "$(uname -s)" in
    Darwin) OS="macos" ;;
    Linux)
        if grep -qi microsoft /proc/version 2>/dev/null; then
            OS="wsl"
        else
            OS="linux"
        fi
        ;;
    *) OS="unknown" ;;
esac
log "Detected OS: $OS"

# --- 2. Check Python 3.11+ ---------------------------------------------------

PYTHON_BIN=""
for candidate in python3.11 python3.12 python3.13 python3; do
    if command -v "$candidate" >/dev/null 2>&1; then
        ver=$("$candidate" -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")')
        major=$(echo "$ver" | cut -d. -f1)
        minor=$(echo "$ver" | cut -d. -f2)
        if [ "$major" -eq 3 ] && [ "$minor" -ge 11 ]; then
            PYTHON_BIN="$candidate"
            break
        fi
    fi
done

if [ -z "$PYTHON_BIN" ]; then
    err "Python 3.11+ not found."
    read -r -p "Install Python 3.11 now? [y/N] " reply
    if [[ "$reply" =~ ^[Yy]$ ]]; then
        case "$OS" in
            macos) brew install python@3.11 ;;
            linux|wsl) sudo apt-get update && sudo apt-get install -y python3.11 python3.11-venv ;;
            *) err "Unsupported OS for automatic Python install. Please install Python 3.11+ manually."; exit 1 ;;
        esac
        PYTHON_BIN="python3.11"
    else
        err "Python 3.11+ is required. Aborting."
        exit 1
    fi
fi
log "Using Python: $PYTHON_BIN ($($PYTHON_BIN --version))"

# --- 3. Check / install Ollama ----------------------------------------------

if ! command -v ollama >/dev/null 2>&1; then
    log "Ollama not found, installing via official install script..."
    if [ "$OS" = "macos" ]; then
        if command -v brew >/dev/null 2>&1; then
            brew install ollama
        else
            curl -fsSL https://ollama.com/install.sh | sh
        fi
    else
        curl -fsSL https://ollama.com/install.sh | sh
    fi
else
    log "Ollama already installed: $(ollama --version 2>/dev/null || echo unknown)"
fi

# --- 4. Install Python dependencies -----------------------------------------

log "Installing SMOE engine and dependencies (this may take a minute)..."
"$PYTHON_BIN" -m pip install --upgrade pip >/dev/null
"$PYTHON_BIN" -m pip install -e "${ENGINE_DIR}[all]"

# --- 5. Run ModelManager startup check ---------------------------------------

log "Selecting and pulling the right model for this machine's RAM..."
STARTUP_OUTPUT=$("$PYTHON_BIN" - <<'PYEOF'
import asyncio
from smoe.engine.core.model_manager import ModelManager

async def main():
    manager = ModelManager()
    model = await manager.startup_check()
    health = await manager.health_check()
    print(f"MODEL={model}")
    print(f"RAM_GB={health['available_ram_gb']}")
    print(f"HEADROOM_GB={health['ram_headroom_gb']}")
    print(f"STATUS={health['status']}")

asyncio.run(main())
PYEOF
)
echo "$STARTUP_OUTPUT"
SELECTED_MODEL=$(echo "$STARTUP_OUTPUT" | grep '^MODEL=' | cut -d= -f2)
RAM_GB=$(echo "$STARTUP_OUTPUT" | grep '^RAM_GB=' | cut -d= -f2)

# --- 6. Create .env from .env.example ----------------------------------------

ENV_FILE="$SCRIPT_DIR/docker/.env"
ENV_EXAMPLE="$SCRIPT_DIR/docker/.env.example"

if [ ! -f "$ENV_FILE" ]; then
    cp "$ENV_EXAMPLE" "$ENV_FILE"
    log "Created $ENV_FILE"
    read -r -p "Enter ANTHROPIC_API_KEY (leave blank to skip): " anthropic_key
    read -r -p "Enter OPENAI_API_KEY (leave blank to skip): " openai_key
    if [ -n "$anthropic_key" ]; then
        sed -i.bak "s|^ANTHROPIC_API_KEY=.*|ANTHROPIC_API_KEY=$anthropic_key|" "$ENV_FILE" && rm -f "$ENV_FILE.bak"
    fi
    if [ -n "$openai_key" ]; then
        sed -i.bak "s|^OPENAI_API_KEY=.*|OPENAI_API_KEY=$openai_key|" "$ENV_FILE" && rm -f "$ENV_FILE.bak"
    fi
else
    log "$ENV_FILE already exists, leaving it untouched."
fi

# --- 7. Optional system service ----------------------------------------------

read -r -p "Install SMOE as a system service so it starts on boot? [y/N] " install_service
if [[ "$install_service" =~ ^[Yy]$ ]]; then
    if [ "$OS" = "macos" ]; then
        PLIST="$HOME/Library/LaunchAgents/com.smoe.engine.plist"
        cat > "$PLIST" <<PLIST_EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.smoe.engine</string>
  <key>ProgramArguments</key>
  <array>
    <string>$PYTHON_BIN</string>
    <string>-m</string>
    <string>uvicorn</string>
    <string>smoe.engine.api.server:app</string>
    <string>--host</string><string>0.0.0.0</string>
    <string>--port</string><string>8080</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>WorkingDirectory</key><string>$ENGINE_DIR</string>
</dict>
</plist>
PLIST_EOF
        launchctl load "$PLIST" 2>/dev/null || true
        log "Installed launchd service: $PLIST"
    elif [ "$OS" = "linux" ] || [ "$OS" = "wsl" ]; then
        SERVICE_FILE="/etc/systemd/system/smoe-engine.service"
        sudo bash -c "cat > $SERVICE_FILE" <<SERVICE_EOF
[Unit]
Description=SMOE Engine
After=network.target

[Service]
WorkingDirectory=$ENGINE_DIR
ExecStart=$PYTHON_BIN -m uvicorn smoe.engine.api.server:app --host 0.0.0.0 --port 8080
Restart=always
User=$(whoami)

[Install]
WantedBy=multi-user.target
SERVICE_EOF
        sudo systemctl daemon-reload
        sudo systemctl enable --now smoe-engine
        log "Installed and started systemd service: smoe-engine"
    else
        err "System service installation not supported on this OS."
    fi
else
    log "Skipping system service install. Start manually with:"
    log "  $PYTHON_BIN -m uvicorn smoe.engine.api.server:app --host 0.0.0.0 --port 8080"
fi

# --- 8. Summary ----------------------------------------------------------------

echo
echo "===================== SMOE install summary ====================="
echo " Model selected:     ${SELECTED_MODEL:-unknown}"
echo " RAM available:      ${RAM_GB:-unknown} GB"
echo " Endpoint:            $ENDPOINT"
echo " Health check:        $ENDPOINT/health"
echo "==================================================================="
