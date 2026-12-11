#!/usr/bin/env bash
set -e

echo "[1/4] Copiando archivos a /opt/proyecto-so-p1..."
sudo mkdir -p /opt/proyecto-so-p1/src
sudo cp -r src/* /opt/proyecto-so-p1/src/

echo "[2/4] Configurando reglas de firewall UFW (puertos 3005 y 3006)..."
sudo ufw allow 22/tcp || true
sudo ufw allow 3005/tcp || true
sudo ufw allow 3006/tcp || true

echo "[3/4] Instalando y activando unidad systemd..."
sudo cp systemd/cgroup-service.service /etc/systemd/system/cgroup-service.service
sudo systemctl daemon-reload
sudo systemctl enable --now cgroup-service

echo "[4/4] Verificando estado y endpoints..."
systemctl is-active cgroup-service
curl -s http://localhost:3005/health
echo ""
curl -s http://localhost:3006/health
echo ""
