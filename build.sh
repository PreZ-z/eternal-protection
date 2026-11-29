#!/bin/bash
set -e

echo "[WraithByte] Installing .NET 8 SDK..."
curl -fsSL https://dot.net/v1/dotnet-install.sh | bash -s -- --channel 8.0 --install-dir "$HOME/.dotnet"
export DOTNET_ROOT="$HOME/.dotnet"
export PATH="$HOME/.dotnet:$PATH"
export DOTNET_CLI_TELEMETRY_OPTOUT=1

echo "[WraithByte] .NET version: $(dotnet --version)"
echo "[WraithByte] Building Blazor WASM..."
dotnet publish WraithByte/WraithByte.Wasm/WraithByte.Wasm.csproj -c Release -o _blazor_out

echo "[WraithByte] Build complete."
