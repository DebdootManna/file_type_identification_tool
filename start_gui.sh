#!/bin/bash

# Start the File Type Identification Tool GUI

echo "🚀 Starting File Type Identification Tool GUI..."

# Check if port 8000 is already in use
if lsof -Pi :8000 -sTCP:LISTEN -t >/dev/null ; then
    echo "⚠️ Port 8000 is already in use. Attempting to kill the existing process..."
    lsof -ti :8000 | xargs kill -9
    sleep 1
fi

# Check for virtual environment
if [ ! -d "venv" ]; then
    echo "📦 Creating virtual environment..."
    python3 -m venv venv
fi

# Use the virtual environment's python explicitly
PYTHON_BIN="./venv/bin/python"

# Install/update dependencies
echo "📦 Checking/Installing dependencies..."
$PYTHON_BIN -m pip install -r requirements.txt --quiet

# Start the FastAPI backend in the background
echo "📡 Starting FastAPI backend on http://localhost:8000..."
# Use -u for unbuffered output to ensure logs are written immediately
$PYTHON_BIN -u -m backend.main > backend.log 2>&1 &
BACKEND_PID=$!

# Give backend a moment to start and check if it's still running
echo "⏳ Waiting for backend to initialize..."
sleep 4

if ! kill -0 $BACKEND_PID 2>/dev/null; then
    echo "❌ Backend failed to start. Last few lines of backend.log:"
    tail -n 20 backend.log
    exit 1
fi

# Verify the backend is responding
if ! curl -s http://localhost:8000/ > /dev/null; then
    echo "❌ Backend is running but not responding on http://localhost:8000."
    echo "Check backend.log for details."
    tail -n 20 backend.log
    # kill $BACKEND_PID # Don't kill yet, user might want to debug
    exit 1
fi

echo "✅ Backend is healthy!"

# Start the Next.js frontend
echo "💻 Starting Next.js frontend on http://localhost:3000..."
cd frontend

# Install frontend dependencies if missing
if [ ! -d "node_modules" ]; then
    echo "📦 Installing frontend dependencies..."
    npm install --quiet
fi

# Start frontend in the background
npm run dev &
FRONTEND_PID=$!

# Handle shutdown
trap "kill $BACKEND_PID $FRONTEND_PID; echo 'Stopping servers...'; exit" INT TERM

echo "✨ All systems go!"
echo "🔗 Frontend: http://localhost:3000"
echo "🔗 Backend:  http://localhost:8000"
echo "Press Ctrl+C to stop."

# Wait for processes
wait
