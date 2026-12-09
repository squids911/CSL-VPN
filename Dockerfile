# Образ серверной части CSL-VPN (control plane). Для реального WireGuard/SoftEther
# используйте полноценный хост или привилегированный контейнер с --cap-add=NET_ADMIN.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CSLVPN_DATA=/var/lib/cslvpn \
    CSLVPN_DOWNLOADS=/var/lib/cslvpn/downloads

WORKDIR /opt/cslvpn
COPY server/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

COPY server/cslvpn ./cslvpn
COPY server/templates ./templates
COPY server/static ./static

RUN useradd --system --uid 10001 cslvpn \
    && mkdir -p /var/lib/cslvpn/downloads \
    && chown -R cslvpn:cslvpn /var/lib/cslvpn
USER cslvpn
VOLUME ["/var/lib/cslvpn"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health')"

CMD ["uvicorn", "cslvpn.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-proxy-headers"]
