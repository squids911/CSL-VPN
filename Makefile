.PHONY: help install dev test test-server test-client lint check-ps check-env check-wxs check-gui check-upload run build-deb build-rpm clean

help:
	@echo "CSL-VPN · цели:"
	@echo "  make install       установка зависимостей сервера и клиента"
	@echo "  make dev           запуск сервера с автоперезагрузкой (lab-режим)"
	@echo "  make test          все тесты"
	@echo "  make check-ps      проверка PowerShell-скриптов (BOM/кавычки/скобки)"
	@echo "  make check-env     server.env: пароли со спецсимволами читаются bash и systemd"
	@echo "  make check-wxs     WiX-файл MSI: ссылки на файлы и компоненты"
	@echo "  make check-gui     smoke-прогон GUI без дисплея"
	@echo "  make check-upload  синтаксис scripts/upload-client-artifacts.sh"
	@echo "  make build-deb     сборка .deb клиента"
	@echo "  make build-rpm     сборка .rpm клиента"
	@echo "  make clean         очистка артефактов"

install:
	python3 -m venv .venv
	.venv/bin/pip install -r server/requirements.txt pytest

dev:
	cd server && CSLVPN_DEMO=1 ../.venv/bin/uvicorn cslvpn.main:app --no-proxy-headers --reload --host 0.0.0.0 --port 8000

check-ps:
	python3 scripts/check-ps1.py

check-env:
	python3 scripts/check-env-quoting.py

check-wxs:
	python3 scripts/check-wxs.py

check-upload:
	bash -n scripts/upload-client-artifacts.sh
	bash -n scripts/reset-ssh-host-keys.sh
	./scripts/upload-client-artifacts.sh --help >/dev/null
	python3 scripts/check-ps1.py scripts/Upload-CslVpnClients.ps1 scripts/Reset-CslSshHostKey.ps1 scripts/Invoke-CslVpnNodeScript.ps1 scripts/Set-CslVpnGhToken.ps1
	@echo "upload-client-artifacts.sh: OK"

check-gui:
	CSLVPN_DRY_RUN=1 python3 scripts/smoke_gui.py

test: test-server test-client

test-server:
	cd server && python3 -m pytest -q

test-client:
	cd client && python3 -m pytest -q

run:
	cd server && python3 -m uvicorn cslvpn.main:app --no-proxy-headers --host 0.0.0.0 --port 8000

build-deb:
	./scripts/build-client-deb.sh 0.1.0

build-rpm:
	./scripts/build-client-rpm.sh 0.1.0

clean:
	rm -rf packaging/debian/build packaging/debian/dist packaging/rpm/dist packaging/rpm/rpmbuild
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
