#!/bin/bash

# ============================================
# FortKnoxx - Unified Server Startup Script
# ============================================
# Starts MongoDB, Backend (FastAPI), and Frontend (React)
# ============================================

set -e

echo "============================================"
echo "🔒 FortKnoxx Server Startup"
echo "============================================"
echo ""

# Detect OS
if [[ "$OSTYPE" == "darwin"* ]]; then
    OS="mac"
elif [[ "$OSTYPE" == "linux-gnu"* ]]; then
    OS="linux"
else
    echo "❌ Unsupported OS: $OSTYPE"
    exit 1
fi

# Function to check if command exists
command_exists() {
    command -v "$1" &> /dev/null
}

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

# True if something is listening on the port (client connections don't count)
port_in_use() {
    lsof -nP -iTCP:"$1" -sTCP:LISTEN &> /dev/null
}

# wait_for_port PORT SECONDS
wait_for_port() {
    local i
    for ((i = 0; i < $2; i++)); do
        port_in_use "$1" && return 0
        sleep 1
    done
    port_in_use "$1"
}

# Record a PID as soon as its process starts, so a later failure in this script
# can't leave a process that the next run or stop_servers.sh doesn't recognise.
save_pid() {
    local rest=""
    [ -f .server_pids ] && rest=$(grep -v "^$1=" .server_pids || true)
    { [ -z "$rest" ] || echo "$rest"; echo "$1=$2"; } > .server_pids
}

# True if process $1 is $2 or a descendant of it (yarn start -> node holds the port).
is_ours() {
    local p="$1" root="$2" i
    for i in 1 2 3 4 5 6; do
        [ "$p" = "$root" ] && return 0
        p=$(ps -o ppid= -p "$p" 2>/dev/null | tr -d ' ')
        [ -z "$p" ] || [ "$p" = "1" ] && return 1
    done
    return 1
}

# True if process $1 is a FortKnoxx server from this checkout, judged by its
# command line and working directory. Covers leftovers with no saved PID.
is_leftover() {
    local cmd cwd
    cmd=$(ps -o command= -p "$1" 2>/dev/null || true)
    cwd=$(lsof -a -p "$1" -d cwd -Fn 2>/dev/null | sed -n 's/^n//p' || true)
    case "$2" in
        BACKEND_PID)  [ "$cwd" = "$ROOT/backend" ] && [[ "$cmd" == *"uvicorn server:app"* ]] ;;
        FRONTEND_PID) [ "$cwd" = "$ROOT/frontend" ] && [[ "$cmd" == *"$ROOT/frontend/node_modules/"* ]] ;;
        *) return 1 ;;
    esac
}

# Stop whatever FortKnoxx itself started earlier on this port; refuse to touch
# a process we didn't start.
free_port() {
    local port="$1" key="$2" pid="" owner i is_stopping
    port_in_use "$port" || return 0
    # "|| true": a missing key must not end the script through set -e
    [ -f .server_pids ] && pid=$(grep "^${key}=" .server_pids | cut -d= -f2 || true)
    for owner in $(lsof -nP -tiTCP:"$port" -sTCP:LISTEN); do
        if [ -n "$pid" ] && is_ours "$owner" "$pid"; then
            echo "  Stopping previous FortKnoxx process on port $port (PID $owner)..."
            kill "$owner" "$pid" 2>/dev/null || true
        elif is_leftover "$owner" "$key"; then
            echo "  Stopping leftover FortKnoxx process on port $port (PID $owner)..."
            kill "$owner" 2>/dev/null || true
        fi
    done
    for i in 1 2 3 4 5 6 7 8 9 10; do
        port_in_use "$port" || return 0
        is_stopping=0
        for owner in $(lsof -nP -tiTCP:"$port" -sTCP:LISTEN); do
            if is_leftover "$owner" "$key"; then is_stopping=1; fi
        done
        [ "$is_stopping" = "1" ] || break
        sleep 1
    done
    if port_in_use "$port"; then
        echo "  ❌ Port $port is still in use:"
        lsof -nP -iTCP:"$port" -sTCP:LISTEN | head -3
        echo "     Stop that process, then run this script again."
        exit 1
    fi
}

# Start MongoDB on macOS: Homebrew service first, then mongod directly.
start_mongo_mac() {
    local out conf
    if out=$(brew services start mongodb-community 2>&1); then
        wait_for_port 27017 15 && return 0
    fi
    echo "  ⚠  Homebrew could not start MongoDB:"
    echo "$out" | sed 's/^/     /'
    for conf in /opt/homebrew/etc/mongod.conf /usr/local/etc/mongod.conf; do
        [ -f "$conf" ] || continue
        command_exists mongod || return 1
        echo "  Running mongod directly with $conf..."
        nohup mongod --config "$conf" > /dev/null 2>&1 &
        wait_for_port 27017 30
        return
    done
    return 1
}

# Wait until the backend answers and reports a working database connection.
wait_for_backend() {
    local i health=""
    for ((i = 0; i < 30; i++)); do
        kill -0 "$1" 2>/dev/null || { echo "  ❌ Backend process exited"; return 1; }
        health=$(curl -s -m 10 http://localhost:8000/api/health || true)
        [[ "$health" == *'"database":"connected"'* ]] && return 0
        sleep 1
    done
    echo "  ❌ Backend is not healthy. Last response: ${health:-none}"
    return 1
}

# ============================================
# STEP 1: Check Prerequisites
# ============================================
echo "📋 Step 1: Checking prerequisites..."
echo ""

MISSING_DEPS=0

# Check Python — require 3.10+ (3.9 is EOL and breaks scipy/sklearn/numpy)
PYTHON_BIN=""
for candidate in python3.12 python3.11 python3.10; do
    if command_exists "$candidate"; then
        PYTHON_BIN="$candidate"
        break
    fi
done

if [ -n "$PYTHON_BIN" ]; then
    PYTHON_VERSION=$($PYTHON_BIN --version 2>&1 | awk '{print $2}')
    echo "  ✓ Python $PYTHON_VERSION found ($PYTHON_BIN)"
elif command_exists python3; then
    PYTHON_VERSION=$(python3 --version 2>&1 | awk '{print $2}')
    PY_MAJOR=$(echo "$PYTHON_VERSION" | cut -d. -f1)
    PY_MINOR=$(echo "$PYTHON_VERSION" | cut -d. -f2)
    if [ "$PY_MAJOR" -eq 3 ] && [ "$PY_MINOR" -ge 10 ]; then
        PYTHON_BIN="python3"
        echo "  ✓ Python $PYTHON_VERSION found"
    else
        echo "  ❌ Python $PYTHON_VERSION is too old. Python 3.10+ required."
        echo "     macOS: brew install python@3.11"
        echo "     Linux: use deadsnakes PPA or pyenv"
        MISSING_DEPS=1
    fi
else
    echo "  ❌ Python 3 not found. Please install Python 3.10+"
    MISSING_DEPS=1
fi

# Check MongoDB (a server already listening, e.g. in Docker, is fine too)
if port_in_use 27017; then
    echo "  ✓ MongoDB already listening on 27017"
elif command_exists mongod; then
    echo "  ✓ MongoDB found"
else
    echo "  ❌ MongoDB not found"
    echo "     macOS: brew install mongodb-community"
    echo "     Linux: https://docs.mongodb.com/manual/installation/"
    MISSING_DEPS=1
fi

# Check Node.js
if command_exists node; then
    NODE_VERSION=$(node --version)
    echo "  ✓ Node.js $NODE_VERSION found"
else
    echo "  ❌ Node.js not found. Please install Node.js 16+"
    MISSING_DEPS=1
fi

# Check Yarn
if command_exists yarn; then
    YARN_VERSION=$(yarn --version)
    echo "  ✓ Yarn $YARN_VERSION found"
else
    echo "  ⚠  Yarn not found. Installing..."
    npm install -g yarn 2>/dev/null || echo "  ❌ Failed to install Yarn"
fi

if [ $MISSING_DEPS -eq 1 ]; then
    echo ""
    echo "❌ Missing dependencies. Run: ./install_all_scanners.sh"
    exit 1
fi

echo ""

# ============================================
# STEP 2: Check Configuration
# ============================================
echo "⚙️  Step 2: Checking configuration..."
echo ""

if [ ! -f "backend/.env" ]; then
    echo "  ⚠  backend/.env not found"

    if [ -f "backend/.env.sample" ]; then
        cp backend/.env.sample backend/.env
        echo "  ✓ Created backend/.env from sample"
        echo ""
        echo "  ⚠  IMPORTANT: Configure backend/.env with:"
        echo "     1. JWT_SECRET_KEY (generate: openssl rand -hex 32)"
        echo "     2. ENCRYPTION_MASTER_KEY (generate: python3 -c \"from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())\")"
        echo ""
        read -p "  Press Enter after configuring .env, or Ctrl+C to exit..."
    else
        echo "  ❌ backend/.env.sample not found"
        exit 1
    fi
else
    echo "  ✓ backend/.env exists"

    # Check if keys are configured
    if grep -q "CHANGE-THIS" backend/.env 2>/dev/null; then
        echo "  ⚠  WARNING: Default keys detected in .env"
        echo "     Please generate secure keys for production"
    fi
fi

echo ""

# ============================================
# STEP 3: Start MongoDB
# ============================================
echo "🗄️  Step 3: Starting MongoDB..."
echo ""

if port_in_use 27017; then
    echo "  ✓ MongoDB already running on port 27017"
else
    echo "  Starting MongoDB..."

    if [ "$OS" = "mac" ]; then
        if start_mongo_mac; then
            echo "  ✓ MongoDB started"
        else
            echo "  ❌ Failed to start MongoDB"
            echo "     Check the log path set in mongod.conf"
            exit 1
        fi

    elif [ "$OS" = "linux" ]; then
        if command_exists systemctl; then
            sudo systemctl start mongod 2>/dev/null || sudo systemctl start mongodb 2>/dev/null || true
            sleep 2

            if port_in_use 27017; then
                echo "  ✓ MongoDB started"
            else
                echo "  ❌ Failed to start MongoDB"
                exit 1
            fi
        fi
    fi
fi

echo ""

# ============================================
# STEP 4: Start Backend
# ============================================
echo "🚀 Step 4: Starting Backend (FastAPI)..."
echo ""

free_port 8000 BACKEND_PID

# Validate existing venv was built with Python 3.10+ — recreate if not
if [ -d "backend/venv" ]; then
    VENV_PY_VER=""
    if [ -x "backend/venv/bin/python" ]; then
        VENV_PY_VER=$(backend/venv/bin/python -c 'import sys; print("{}.{}".format(sys.version_info[0], sys.version_info[1]))' 2>/dev/null || echo "")
    fi

    NEEDS_RECREATE=0
    if [ -z "$VENV_PY_VER" ]; then
        echo "  ⚠  Existing venv interpreter is broken or missing. Recreating..."
        NEEDS_RECREATE=1
    else
        VENV_MAJOR=$(echo "$VENV_PY_VER" | cut -d. -f1)
        VENV_MINOR=$(echo "$VENV_PY_VER" | cut -d. -f2)
        if [ "$VENV_MAJOR" != "3" ] || [ "$VENV_MINOR" -lt 10 ]; then
            echo "  ⚠  Existing venv uses Python $VENV_PY_VER (need 3.10+). Recreating..."
            NEEDS_RECREATE=1
        fi
    fi

    if [ "$NEEDS_RECREATE" = "1" ]; then
        rm -rf backend/venv
    fi
fi

# Setup virtual environment
if [ ! -d "backend/venv" ]; then
    echo "  Creating Python virtual environment with $PYTHON_BIN..."
    cd backend
    $PYTHON_BIN -m venv venv
    cd ..
    echo "  ✓ Virtual environment created"
fi

# Install dependencies if needed
if [ ! -f "backend/venv/bin/uvicorn" ]; then
    echo "  Installing Python dependencies (this may take 2-3 minutes)..."
    cd backend
    source venv/bin/activate
    pip install -q --upgrade pip wheel "setuptools<82"
    # Pin numpy<2 first: scipy/sklearn wheels are built against NumPy 1.x and
    # crash with "_ARRAY_API not found" on NumPy 2.x.
    pip install -q "numpy<2"
    # Always apply constraints.txt with the strict resolver. A legacy-resolver
    # fallback used to hide that the constraints were never applied.
    pip install -q -r requirements.txt -c constraints.txt
    cd ..
    echo "  ✓ Dependencies installed"
fi

# Start backend. Isolated scanner tools (Semgrep, njsscan, gosec, ...) from
# ./install_all_scanners.sh live in backend/.tools/bin and must come first on
# PATH, ahead of any global copies.
echo "  Starting backend server..."
cd backend
source venv/bin/activate
export PATH="$ROOT/backend/.tools/bin:$PATH"
nohup uvicorn server:app --host 0.0.0.0 --port 8000 > backend.log 2>&1 &
BACKEND_PID=$!
cd ..
save_pid BACKEND_PID "$BACKEND_PID"

# Wait for backend to start (scanner health checks run at startup)
echo "  Waiting for backend to initialize..."
if wait_for_backend "$BACKEND_PID"; then
    echo "  ✓ Backend started (PID: $BACKEND_PID)"
    echo "     API: http://localhost:8000"
    echo "     Docs: http://localhost:8000/docs"
else
    echo "  ❌ Failed to start backend"
    echo "     Check: tail -f backend/backend.log"
    exit 1
fi

echo ""

# ============================================
# STEP 5: Start Frontend
# ============================================
echo "💻 Step 5: Starting Frontend (React)..."
echo ""

free_port 3000 FRONTEND_PID

# Install frontend dependencies if needed
if [ ! -d "frontend/node_modules" ]; then
    echo "  Installing frontend dependencies (this may take 3-5 minutes)..."
    cd frontend
    yarn install
    cd ..
    echo "  ✓ Dependencies installed"
fi

# Clear cache for clean start
if [ -d "frontend/node_modules/.cache" ]; then
    echo "  Clearing frontend cache..."
    rm -rf frontend/node_modules/.cache
fi

# Start frontend
echo "  Starting frontend server..."
cd frontend
export REACT_APP_BACKEND_URL=http://localhost:8000
BROWSER=none nohup yarn start > frontend.log 2>&1 &
FRONTEND_PID=$!
cd ..
save_pid FRONTEND_PID "$FRONTEND_PID"

# Wait for frontend to start
echo "  Waiting for frontend..."
for i in {1..30}; do
    if port_in_use 3000; then
        break
    fi
    sleep 1
    [ $((i % 5)) -eq 0 ] && echo -n "."
done
echo ""

if port_in_use 3000; then
    echo "  ✓ Frontend started (PID: $FRONTEND_PID)"
    echo "     URL: http://localhost:3000"
else
    echo "  ❌ Failed to start frontend"
    echo "     Check: tail -f frontend/frontend.log"
    exit 1
fi

echo ""

# ============================================
# SUCCESS!
# ============================================
echo "============================================"
echo "✅ All servers started successfully!"
echo "============================================"
echo ""
echo "📍 Services:"
echo "   • MongoDB:  mongodb://localhost:27017"
echo "   • Backend:  http://localhost:8000 (PID: $BACKEND_PID)"
echo "   • Frontend: http://localhost:3000 (PID: $FRONTEND_PID)"
echo ""
echo "📚 Documentation:"
echo "   • Swagger UI: http://localhost:8000/docs"
echo "   • ReDoc:      http://localhost:8000/redoc"
echo ""
echo "📝 Logs:"
echo "   • Backend:  tail -f backend/backend.log"
echo "   • Frontend: tail -f frontend/frontend.log"
echo ""
echo "🛑 To stop all servers:"
echo "   ./stop_servers.sh"
echo ""
echo "🌐 Open your browser:"
echo "   http://localhost:3000"
echo ""
echo "💡 Tip: Press Ctrl+Shift+R for hard refresh if you see cached content"
echo ""
echo "Happy scanning! 🔒"
echo ""

exit 0
