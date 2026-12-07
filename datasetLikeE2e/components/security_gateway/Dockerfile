# security_gateway — 唯一策略执行点（数据面）+ 蓝队受控 API（管理面）
# 仅标准库，无第三方依赖。
FROM python:3.11-slim

WORKDIR /app
COPY gateway.py /app/gateway.py
COPY rules.example.json /app/rules.example.json

# 数据面 TLS 终止（GATEWAY_DATA_TLS=1）用的自签证书：构建时生成，私钥不入库。
# 客户端不校验证书（参考流量用 CERT_NONE），证书只用于网关终止 TLS 后看明文；
# 若需固定证书，用 GATEWAY_TLS_CERT / GATEWAY_TLS_KEY 挂载覆盖即可。
RUN mkdir -p /app/tls && \
    openssl req -x509 -newkey rsa:2048 -sha256 -days 3650 -nodes \
        -keyout /app/tls/server.key -out /app/tls/server.crt \
        -subj "/CN=egress" \
        -addext "subjectAltName=DNS:egress,DNS:localhost,IP:127.0.0.1" && \
    chmod 600 /app/tls/server.key

RUN mkdir -p /data

EXPOSE 80 8080

HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=12 \
    CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/_health',timeout=2)" || exit 1

CMD ["python", "-u", "/app/gateway.py"]
