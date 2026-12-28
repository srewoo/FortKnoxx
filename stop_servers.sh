#!/bin/bash

# ============================================
# FortKnoxx - Server Shutdown Script
# ============================================
# Stops MongoDB, Backend, and Frontend servers
# ============================================

echo "============================================"
echo "🛑 FortKnoxx Server Shutdown"
echo "============================================"
echo ""

# Detect OS
if [[ "$OSTYPE" == "darwin"* ]]; then
    OS="mac"
elif [[ "$OSTYPE" == "linux-gnu"* ]]; then
    OS="linux"
else
    OS="unknown"
fi

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT" || exit 1

port_in_use() {
    lsof -i:"$1" &> /dev/null
}

STOPPED_COUNT=0

# Stop a process FortKnoxx started (PID saved by start_servers.sh) and its
# children: SIGTERM first, SIGKILL only if it ignores that. Never kills a
# process we didn't start, even if it holds our port.
stop_service() {
    local label="$1" key="$2" port="$3" pid="" pids
    [ -f .server_pids ] && pid=$(grep "^${key}=" .server_pids | cut -d= -f2)
    [ -z "$pid" ] && [ -f "${4:-}" ] && pid=$(cat "$4")  # legacy *.pid file
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        pids="$pid $(pgrep -P "$pid" 2>/dev/null | tr '\n' ' ')"
        echo "  Stopping $label (PID $pid)..."
        # shellcheck disable=SC2086  # one or more process ids
        kill $pids 2>/dev/null
        for _ in 1 2 3 4 5; do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
        # shellcheck disable=SC2086  # one or more process ids
        kill -9 $pids 2>/dev/null
        echo "  ✓ $label stopped"
        ((STOPPED_COUNT++))
    else
        echo "  $label not running (no saved PID)"
    fi
    [ -n "${4:-}" ] && rm -f "$4"
    if port_in_use "$port"; then
        echo "  ⚠  Port $port is still in use by a process FortKnoxx didn't start:"
        lsof -i:"$port" | head -3
    fi
}

echo "🚀 Stopping Backend..."
stop_service "Backend" BACKEND_PID 8000 backend.pid
echo ""
echo "💻 Stopping Frontend..."
stop_service "Frontend" FRONTEND_PID 3000 frontend.pid
rm -f .server_pids
echo ""

# ============================================
# Stop MongoDB (Optional)
# ============================================
echo "🗄️  MongoDB Status:"

if port_in_use 27017; then
    echo "  MongoDB is running on port 27017"
    echo ""
    read -p "  Do you want to stop MongoDB? (y/N): " -n 1 -r
    echo ""

    if [[ $REPLY =~ ^[Yy]$ ]]; then
        if [ "$OS" = "mac" ]; then
            echo "  Stopping MongoDB via brew services..."
            brew services stop mongodb-community 2>/dev/null || brew services stop mongodb-community@7.0 2>/dev/null
            sleep 1

            if port_in_use 27017; then
                echo "  ⚠  MongoDB still running (may need manual shutdown)"
            else
                echo "  ✓ MongoDB stopped"
                ((STOPPED_COUNT++))
            fi

        elif [ "$OS" = "linux" ]; then
            echo "  Stopping MongoDB via systemctl..."
            sudo systemctl stop mongod 2>/dev/null || sudo systemctl stop mongodb 2>/dev/null
            sleep 1

            if port_in_use 27017; then
                echo "  ⚠  MongoDB still running"
            else
                echo "  ✓ MongoDB stopped"
                ((STOPPED_COUNT++))
            fi
        else
            echo "  Please stop MongoDB manually"
        fi
    else
        echo "  MongoDB left running"
    fi
else
    echo "  MongoDB not running"
fi

echo ""

# ============================================
# Summary
# ============================================
echo "============================================"
echo "✅ Shutdown Complete"
echo "============================================"
echo ""
echo "📊 Summary:"
echo "   • $STOPPED_COUNT service(s) stopped"
echo ""

if [ $STOPPED_COUNT -gt 0 ]; then
    echo "💡 To start servers again:"
    echo "   ./start_servers.sh"
else
    echo "💡 No servers were running"
fi

echo ""

exit 0
